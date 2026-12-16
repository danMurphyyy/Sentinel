"""Identity checks: is this the package it looks like? Mostly for new packages."""
from rapidfuzz import fuzz

from kb.normalise import normalise_name
from detect.models import Signal


def _squash(name):
    return name.replace("-", "").replace("_", "").replace(".", "")


def check(dep, history, cfg, now):
    icfg = cfg["identity"]
    name = normalise_name(dep.ecosystem, dep.name)
    popular = [normalise_name(dep.ecosystem, p) for p in icfg["popular"].get(dep.ecosystem, [])]
    signals = []

    if name not in popular:
        for pop in popular:
            ratio = fuzz.ratio(name, pop)
            # Same letters, different separators (python-dateutil vs pythondateutil) also counts.
            if ratio >= icfg["typosquat_min_ratio"] or _squash(name) == _squash(pop):
                signals.append(Signal("identity", "typosquat", icfg["typosquat_weight"],
                                      f"name is {ratio:.0f}% similar to the popular package {pop}"))
                break

    hallucinated = {normalise_name(dep.ecosystem, h) for h in icfg["hallucinated"].get(dep.ecosystem, [])}
    if name in hallucinated:
        signals.append(Signal("identity", "slopsquat", icfg["slopsquat_weight"],
                              "name matches one that AI coding tools are known to invent"))

    first = min((v.published for v in history if v.published), default=None)
    if first and (now - first).days < icfg["new_package_days"]:
        signals.append(Signal("identity", "new_package", icfg["new_package_weight"],
                              f"package first published {(now - first).days} days ago"))
    return signals
