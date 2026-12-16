"""Stage 4: detect compromise, cheapest checks first.

1. Knowledge-base lookup (one SQL query). A verified malicious hit ends the check.
2. Registry metadata (one request): identity checks and the version cool-down.
3. Contents (several downloads, read as text): change history against the previous
   version and a long-term baseline. Only for recent versions, local test packages,
   packages already showing a signal, or with deep=True.
4. Deterministic KB matching of what step 3 found: IoCs and capability patterns.

An LLM explanation step would come after 4 and may only add context. See README.
"""
from datetime import datetime, timezone

import httpx

from kb import load_config
from detect import cooldown, history, identity, kbmatch
from detect.models import Dependency, Finding, Signal
from detect.registry import RegistryError


def combine(weights):
    remaining = 1.0
    for w in weights:
        remaining *= 1 - max(0.0, min(1.0, w))
    return 1 - remaining


class Detector:
    def __init__(self, conn, registries, now=None, deep=False, cfg=None):
        self.conn = conn
        self.registries = registries
        self.now = now or datetime.now(timezone.utc)
        self.deep = deep
        self.cfg = cfg or load_config("detection")

    def check(self, dep):
        """Returns the finding for the installed version, plus one for the version a fresh
        install would pull in, when that version is new enough to matter."""
        finding, candidate = self._check(dep)
        out = [finding]
        if candidate and (self.deep or self._recent(candidate)):
            nxt = Dependency(dep.ecosystem, dep.name, candidate.version, None, dep.direct,
                             dep.services)
            later, _ = self._check(nxt, installed=False)
            out.append(later)
        return out

    def _check(self, dep, installed=True):
        f = Finding(dep, installed=installed)

        # 1. KB lookup
        if self.conn is not None:
            f.kb_hits = kbmatch.package_hits(self.conn, dep)
            for hit in f.kb_hits:
                if hit.lane == "verified":
                    if hit.type in kbmatch.MALICIOUS_TYPES:
                        f.verdict = "known_bad"
                        break
                    f.verdict = "known_vulnerable"
                else:
                    f.signals.append(Signal("kb", "kb_watch_hit", self.cfg["kb"]["watch_hit_weight"],
                                            f"watch-lane KB entry {hit.threat_id} ({hit.type}, "
                                            f"confidence {hit.confidence:.2f}); not enough to alert alone"))
            if f.verdict == "known_bad":
                return self._finish(f), None

        # 2. Registry metadata
        try:
            hist = self.registries.history(dep.ecosystem, dep.name)
        except (RegistryError, httpx.HTTPError) as e:
            f.errors.append(f"history: {e}")
            return self._finish(f), None
        target = next((v for v in hist if v.version == dep.version), None)
        f.signals += identity.check(dep, hist, self.cfg, self.now)
        if target:
            f.signals += cooldown.installed_signal(dep, target, self.cfg, self.now)
        candidate = cooldown.next_install(dep, hist, self.now) if installed else None
        if candidate:
            f.signals += cooldown.range_signal(dep, candidate, self.cfg, self.now)

        # 3. Contents and change history
        if target is None:
            f.errors.append(f"{dep.version} not found in the registry")
        elif self._should_scan(dep, target, f):
            try:
                sigs, caps, errors = history.check(dep, hist, self.registries, self.cfg,
                                                   self.cfg["capability_weights"], self.now)
            except (RegistryError, httpx.HTTPError, OSError) as e:
                sigs, caps, errors = [], None, [f"contents: {e}"]
            f.signals += sigs
            f.errors += errors
            if caps is not None:
                f.capabilities = sorted(caps.tags)
                f.iocs = sorted(caps.iocs)
                f.previous_version = getattr(caps, "previous_version", None)
                f.baseline_version = getattr(caps, "baseline_version", None)
                # 4. Deterministic KB matching
                if self.conn is not None:
                    f.signals += kbmatch.ioc_signals(self.conn, caps.iocs, self.cfg)
                    f.signals += kbmatch.capability_signals(self.conn, caps.tags, self.cfg,
                                                                getattr(caps, "baseline_tags", set()))
        return self._finish(f), candidate

    def _recent(self, vi):
        days = self.cfg["history"]["deep_scan_if_newer_than_days"]
        return vi.published is not None and (self.now - vi.published).days < days

    def _should_scan(self, dep, target, f):
        return (self.deep or self.registries.local.has(dep.ecosystem, dep.name)
                or self._recent(target) or any(s.weight >= 0.3 for s in f.signals))

    def _finish(self, f):
        f.signals.sort(key=lambda s: -s.weight)
        f.score = round(combine(s.weight for s in f.signals), 3)
        if f.verdict == "clean":
            v = self.cfg["verdict"]
            f.verdict = ("suspicious" if f.score >= v["suspicious"]
                         else "review" if f.score >= v["review"] else "clean")
        f.route_to_sandbox = f.verdict == "suspicious" or any(s.sandbox for s in f.signals)
        return f
