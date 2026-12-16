"""The schema gate: every record is validated here before it reaches the database.

Invalid records go to data/rejects/{source}/{date}.jsonl with the error.
"""
import ipaddress
import json
import re
from datetime import date
from typing import Annotated, Literal

from pydantic import (AwareDatetime, BaseModel, ConfigDict, Field, ValidationError,
                      field_validator, model_validator)

from kb import data_dir
from kb.extract import CAPABILITY_KEYWORDS, DOMAIN_RE
from kb.normalise import SPEC_PART

HASH_FORMATS = {"md5": re.compile(r"[0-9a-f]{32}"), "sha256": re.compile(r"[0-9a-f]{64}")}


class Gate(BaseModel):
    # strict: a wrong type is rejected, never coerced
    model_config = ConfigDict(extra="forbid", strict=True)


class PackageRef(Gate):
    ecosystem: Literal["npm", "PyPI"]
    name: str = Field(min_length=1, max_length=214)
    versions: list[str] = Field(min_length=1)  # exact versions, "*" or range specs
    status: Literal["known_bad", "known_vulnerable", "last_known_good"]

    @field_validator("versions")
    @classmethod
    def check_versions(cls, versions):
        for v in versions:
            if not v.strip():
                raise ValueError("empty version")
            if v[0] in "<>=":
                if not all(SPEC_PART.fullmatch(part) for part in v.split(",")):
                    raise ValueError(f"bad version range {v!r}")
            elif any(c.isspace() for c in v):
                raise ValueError(f"bad version {v!r}")
        return versions


class IocRef(Gate):
    type: Literal["domain", "ip", "ip_port", "url", "md5", "sha256", "wallet", "file_path"]
    value: str = Field(min_length=1, max_length=2048)
    verified_structured: bool = False

    @model_validator(mode="after")
    def check_format(self):
        value = self.value
        if self.type == "ip":
            ipaddress.ip_address(value)
        elif self.type == "ip_port":
            host, _, port = value.rpartition(":")
            ipaddress.ip_address(host)
            if not port.isdigit() or int(port) > 65535:
                raise ValueError(f"bad port in {value!r}")
        elif self.type == "domain" and not DOMAIN_RE.fullmatch(value):
            raise ValueError(f"bad domain {value!r}")
        elif self.type == "url" and not re.match(r"https?://\S+$", value):
            raise ValueError(f"bad url {value!r}")
        elif self.type in HASH_FORMATS and not HASH_FORMATS[self.type].fullmatch(value):
            raise ValueError(f"bad {self.type} {value!r}")
        return self


class VulnInfo(Gate):
    cve: str = Field(pattern=r"^CVE-\d{4}-\d{4,}$")
    cwes: list[Annotated[str, Field(pattern=r"^(CWE-\d+|NVD-CWE-\w+)$")]] = []
    affected: list[dict] = []  # OSV-style affected entries
    exploited: bool | None = None
    kev_date_added: date | None = Field(default=None, strict=False)
    ransomware_use: bool | None = None


class Record(Gate):
    external_id: str = Field(min_length=1, max_length=512)
    url: str | None = None
    published: AwareDatetime | None = Field(default=None, strict=False)
    modified: AwareDatetime | None = Field(default=None, strict=False)
    withdrawn: bool = False
    cites: str | None = None  # name of the source this report re-reports
    evidence_level: int = Field(ge=0, le=3)
    aliases: list[str] = []
    # None means a plain news item that names nothing we can track.
    threat_type: Literal["malicious_package", "malware_family", "campaign", "exploited_vuln"] | None = None
    threat_name: str | None = None
    entry_vector: Literal["typosquat", "dependency_confusion", "account_takeover",
                          "install_script", "other", "unknown"] = "unknown"
    packages: list[PackageRef] = []
    iocs: list[IocRef] = []
    capabilities: list[str] = []
    vulnerability: VulnInfo | None = None
    source_confidence: int | None = Field(default=None, ge=0, le=100)
    text: str = Field(default="", max_length=100_000)  # untrusted, stored inert

    @field_validator("capabilities")
    @classmethod
    def check_capabilities(cls, tags):
        unknown = set(tags) - set(CAPABILITY_KEYWORDS)
        if unknown:
            raise ValueError(f"unknown capability tags {sorted(unknown)}")
        return tags


def reject(source, data, error):
    folder = data_dir() / "rejects" / source
    folder.mkdir(parents=True, exist_ok=True)
    line = json.dumps({"error": str(error), "record": data}, default=str)
    with open(folder / f"{date.today().isoformat()}.jsonl", "a", encoding="utf-8") as f:
        f.write(line + "\n")


def validate(source, data):
    try:
        return Record.model_validate(data)
    except ValidationError as e:
        reject(source, data, e)
        return None
