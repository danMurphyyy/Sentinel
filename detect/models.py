"""Data passed between Stage 3 (dependencies in), Stage 4 (findings out) and Stage 6."""
from dataclasses import asdict, dataclass, field
from datetime import datetime


@dataclass
class Dependency:
    """One package version a service uses. Stage 3's graph nodes map onto this."""
    ecosystem: str            # "PyPI" or "npm"
    name: str
    version: str              # installed (locked) version
    spec: str | None = None   # allowed range from the manifest, e.g. ">=1.2" or "^1.2.0"
    direct: bool = True
    services: list[str] = field(default_factory=list)


@dataclass
class VersionInfo:
    version: str
    published: datetime | None
    uploader: str | None = None        # who published this version
    maintainers: list[str] = field(default_factory=list)
    repository: str | None = None
    requires: list[str] = field(default_factory=list)  # raw dependency specs


@dataclass
class Artifact:
    """A package version's files, as text. Nothing here is ever executed."""
    files: dict[str, str]                                  # path -> text
    binaries: list[str] = field(default_factory=list)      # paths of non-text files
    skipped: list[str] = field(default_factory=list)       # paths too large to read
    manifest: dict = field(default_factory=dict)           # package.json, for npm


@dataclass
class Evidence:
    file: str
    line: int | None
    snippet: str

    def __str__(self):
        where = f"{self.file}:{self.line}" if self.line else self.file
        return f"{where}  {self.snippet}"


@dataclass
class Signal:
    check: str          # kb | identity | history | match | cooldown
    kind: str           # e.g. capability_added:env_harvest, typosquat, new_maintainer
    weight: float       # 0-1, combined by noisy-OR
    detail: str
    evidence: list[Evidence] = field(default_factory=list)
    sandbox: bool = False


@dataclass
class Finding:
    dependency: Dependency
    signals: list[Signal] = field(default_factory=list)
    kb_hits: list = field(default_factory=list)       # kb.query.Hit
    iocs: list[str] = field(default_factory=list)     # network indicators found in the code
    capabilities: list[str] = field(default_factory=list)
    installed: bool = True   # False: a newer version the manifest range would pull in
    errors: list[str] = field(default_factory=list)   # checks that could not run
    verdict: str = "clean"   # known_bad | known_vulnerable | suspicious | review | clean
    score: float = 0.0
    route_to_sandbox: bool = False
    previous_version: str | None = None   # release before this one (from change history)
    baseline_version: str | None = None   # long-term baseline it was compared with

    def to_dict(self):
        d = asdict(self)
        d["kb_hits"] = [asdict(h) for h in self.kb_hits]
        return d
