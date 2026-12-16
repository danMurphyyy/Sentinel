"""Change history: what this version can do that earlier ones could not.

Compared against the previous version *and* a long-term baseline, so an attacker
who adds one small capability per release (slow drift) is still caught.
"""
import re
from datetime import timedelta

from detect.capabilities import scan
from detect.models import Signal
from detect.versions import is_prerelease

def pick_versions(ecosystem, prior, target, cfg):
    """Return (baseline, previous, versions to scan in order ending with target)."""
    stable = [v for v in prior if not is_prerelease(ecosystem, v.version)] or prior
    previous = stable[-1]
    cutoff = (target.published - timedelta(days=cfg["baseline_min_age_days"])
              if target.published else None)
    old_enough = [v for v in stable if cutoff and v.published and v.published <= cutoff]
    baseline = old_enough[-1] if old_enough else stable[0]

    between = [v for v in stable if baseline is not v and previous is not v
               and stable.index(baseline) < stable.index(v) < stable.index(previous)]
    room = max(0, cfg["max_versions_scanned"] - 3)
    if between and room:
        step = max(1, len(between) // room)
        between = between[::step][:room]
    else:
        between = []
    chain = [baseline] + between + ([previous] if previous is not baseline else []) + [target]
    return baseline, previous, chain


def _circular_gap(hour, hours):
    return min(min(abs(hour - h), 24 - abs(hour - h)) for h in hours)


def metadata_signals(target, prior, cfg):
    signals = []
    known_people = {p for v in prior for p in ([v.uploader] if v.uploader else []) + v.maintainers}
    if known_people:
        new_people = ({target.uploader} if target.uploader else set()) | set(target.maintainers)
        new_people -= known_people
        if new_people:
            signals.append(Signal("history", "new_maintainer", cfg["new_maintainer_weight"],
                                  f"published by {', '.join(sorted(new_people))}, who never "
                                  f"published or maintained an earlier version"))

    hours = [v.published.hour for v in prior if v.published]
    if target.published and len(hours) >= cfg["odd_publish_hour_min_history"]:
        gap = _circular_gap(target.published.hour, hours)
        if gap >= cfg["odd_publish_hour_gap"]:
            signals.append(Signal("history", "odd_publish_hour", cfg["odd_publish_hour_weight"],
                                  f"published at {target.published:%H:%M} UTC, {gap} h away from "
                                  f"every earlier release"))

    prev_repo = next((v.repository for v in reversed(prior) if v.repository), None)
    if prev_repo and _norm_repo(target.repository) != _norm_repo(prev_repo):
        what = f"changed to {target.repository}" if target.repository else "removed"
        signals.append(Signal("history", "repository_changed", cfg["repository_changed_weight"],
                              f"source repository {what} (was {prev_repo})"))
    return signals


def _norm_repo(url):
    if not url:
        return None
    url = url.lower().removeprefix("git+").removesuffix(".git").rstrip("/")
    return url.replace("git://", "https://").replace("ssh://git@", "https://")


def _dep_names(requires):
    return {re.split(r"[\s<>=!~;\[(@^]", r.strip(), maxsplit=1)[0].lower() for r in requires if r.strip()}


def check(dep, history, registries, cfg, weights, now):
    """Returns (signals, target capabilities object, errors)."""
    hcfg = cfg["history"]
    by_version = {v.version: v for v in history}
    target = by_version.get(dep.version)
    if target is None:
        return [], None, [f"{dep.version} is not in the registry history"]
    prior = [v for v in history[:history.index(target)]
             if not target.published or not v.published or v.published <= target.published]

    if not prior:
        caps = _scan(registries, dep, target)
        caps.baseline_tags = set()
        factor = cfg["no_history_factor"]
        signals = [Signal("history", f"capability_present:{tag}", weights.get(tag, 0) * factor,
                          f"first release already has {tag} (no history to compare)",
                          caps.found[tag], tag in cfg["sandbox_capabilities"])
                   for tag in sorted(caps.tags) if weights.get(tag, 0) >= 0.3]
        return signals, caps, []

    baseline, previous, chain = pick_versions(dep.ecosystem, prior, target, hcfg)
    for v in chain:
        registries.details(dep.ecosystem, dep.name, v)
    scanned = [(v, _scan(registries, dep, v)) for v in chain]
    caps = scanned[-1][1]
    base_tags, prev_tags = scanned[0][1].tags, scanned[-2][1].tags
    caps.baseline_tags = base_tags
    caps.previous_version, caps.baseline_version = previous.version, baseline.version

    signals = []
    for tag in sorted(caps.tags - base_tags | caps.tags - prev_tags):
        since = (f"new since {previous.version}" if tag not in prev_tags
                 else f"new since baseline {baseline.version}, added gradually")
        signals.append(Signal("history", f"capability_added:{tag}", weights.get(tag, 0.2),
                              f"{tag}: {since}", caps.found[tag],
                              tag in cfg["sandbox_capabilities"]))

    stealing = {"env_harvest", "credential_file_read", "crypto_wallet"} & caps.tags
    sending = {"network", "install_network"} & caps.tags
    if stealing and sending and (stealing | sending) - base_tags:
        signals.append(Signal("history", "exfil_pattern", cfg["exfil_pattern_weight"],
                              f"reads secrets ({', '.join(sorted(stealing))}) and can send them "
                              f"({', '.join(sorted(sending))}); not both present in "
                              f"{baseline.version}", sandbox=True))

    steps = [len(b.tags - a.tags) for (_, a), (_, b) in zip(scanned, scanned[1:])]
    total = len(caps.tags - base_tags)
    if len(scanned) > 2 and total >= hcfg["slow_drift_min_total"] and max(steps) <= 1:
        trail = " -> ".join(f"{v.version} {sorted(c.tags)}" for v, c in scanned)
        signals.append(Signal("history", "slow_drift", hcfg["slow_drift_weight"],
                              f"{total} capabilities added since {baseline.version}, at most one "
                              f"per release: {trail}"))

    signals += metadata_signals(target, prior, hcfg)
    new_deps = _dep_names(target.requires) - _dep_names(previous.requires)
    if new_deps:
        signals.append(Signal("history", "new_dependency",
                              min(0.5, hcfg["new_dependency_weight"] * len(new_deps)),
                              f"new dependencies since {previous.version}: {', '.join(sorted(new_deps))}"))
    return signals, caps, []


def _scan(registries, dep, vi):
    art = registries.artifact(dep.ecosystem, dep.name, vi.version)
    return scan(art, vi.requires)
