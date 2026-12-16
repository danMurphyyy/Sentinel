"""Version cool-down: brand-new versions wait ~72 h, and ranges that would pull one in are flagged."""
from datetime import timedelta

from detect.models import Signal
from detect.versions import is_prerelease, key, satisfies


def _age_hours(vi, now):
    return (now - vi.published).total_seconds() / 3600 if vi.published else None


def _trusted(dep, vi, cfg):
    return vi.uploader in (cfg["cooldown"]["trusted_publishers"].get(dep.ecosystem) or [])


def installed_signal(dep, vi, cfg, now):
    hours = _age_hours(vi, now)
    if hours is not None and hours < cfg["cooldown"]["hours"] and not _trusted(dep, vi, cfg):
        return [Signal("cooldown", "in_cooldown", cfg["cooldown"]["weight"],
                       f"{vi.version} was published {hours:.0f} h ago, inside the "
                       f"{cfg['cooldown']['hours']} h cool-down")]
    return []


def next_install(dep, history, now):
    """The version a fresh install would get from the manifest range, if newer than the lock."""
    if not dep.spec:
        return None
    locked = key(dep.ecosystem, dep.version)
    candidates = [v for v in history
                  if key(dep.ecosystem, v.version) > locked
                  and not is_prerelease(dep.ecosystem, v.version)
                  and (not v.published or v.published <= now)
                  and satisfies(dep.ecosystem, v.version, dep.spec)]
    return candidates[-1] if candidates else None


def range_signal(dep, candidate, cfg, now):
    hours = _age_hours(candidate, now)
    if hours is not None and hours < cfg["cooldown"]["hours"] and not _trusted(dep, candidate, cfg):
        clears = candidate.published + timedelta(hours=cfg["cooldown"]["hours"])
        return [Signal("cooldown", "range_exposure", cfg["cooldown"]["range_exposure_weight"],
                       f"range {dep.spec!r} would install {candidate.version}, published "
                       f"{hours:.0f} h ago (inside the cool-down). Pin {dep.version} until it "
                       f"clears ({clears:%Y-%m-%d %H:%M} UTC)")]
    return []
