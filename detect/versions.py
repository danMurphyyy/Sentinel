"""Version ordering and range checks: PEP 440 for PyPI, a small semver subset for npm."""
import re

from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.version import InvalidVersion, Version

SEMVER = re.compile(r"v?(\d+)(?:\.(\d+|[xX*]))?(?:\.(\d+|[xX*]))?(?:-([0-9A-Za-z.-]+))?(?:\+\S*)?")


def _semver_key(text):
    m = SEMVER.fullmatch(text.strip())
    if not m:
        return None
    nums = tuple(int(p) if p and p.isdigit() else 0 for p in m.group(1, 2, 3))
    pre = m.group(4)
    # A release sorts after its pre-releases.
    return nums + ((1, "") if pre is None else (0, pre))


def key(ecosystem, version):
    if ecosystem == "PyPI":
        try:
            return (1, Version(version))
        except InvalidVersion:
            return (0, version)
    k = _semver_key(version)
    return (1, k) if k else (0, version)


def sort_versions(ecosystem, infos):
    return sorted(infos, key=lambda vi: key(ecosystem, vi.version))


def is_prerelease(ecosystem, version):
    if ecosystem == "PyPI":
        try:
            return Version(version).is_prerelease
        except InvalidVersion:
            return True
    return "-" in version


def _npm_comparators(part):
    """One space-separated npm range (no ||) -> list of (op, (major, minor, patch))."""
    part = part.strip()
    hyphen = re.fullmatch(r"(\S+)\s+-\s+(\S+)", part)
    if hyphen:
        return [(">=", hyphen.group(1)), ("<=", hyphen.group(2))]
    out = []
    for token in part.split():
        m = re.fullmatch(r"(\^|~|>=|<=|>|<|=)?\s*(.+)", token)
        op, ver = m.group(1) or "", m.group(2)
        if ver in ("*", "x", "X", "latest", ""):
            continue
        sm = SEMVER.fullmatch(ver)
        if not sm:
            raise ValueError(f"unsupported npm range {part!r}")
        major, minor, patch = sm.group(1, 2, 3)
        wild = lambda p: p is None or not p.isdigit()  # noqa: E731
        M = int(major)
        m_ = 0 if wild(minor) else int(minor)
        p = 0 if wild(patch) else int(patch)
        base = f"{M}.{m_}.{p}"
        if op == "^":
            upper = (f"{M + 1}.0.0" if M > 0 else
                     f"0.{m_ + 1}.0" if m_ > 0 or wild(patch) else f"0.0.{p + 1}")
            out += [(">=", base), ("<", upper)]
        elif op == "~" or (op in ("", "=") and (wild(minor) or wild(patch))):
            if op == "" and wild(minor):
                out += [(">=", base), ("<", f"{M + 1}.0.0")]
            else:
                out += [(">=", base), ("<", f"{M}.{m_ + 1}.0")]
        else:
            out.append((op or "=", ver))
    return out


def satisfies(ecosystem, version, spec):
    """Does version fall in spec? Unparseable specs return None (unknown)."""
    if not spec or spec.strip() in ("*", ""):
        return True
    if ecosystem == "PyPI":
        try:
            return Version(version) in SpecifierSet(spec)
        except (InvalidSpecifier, InvalidVersion):
            return None
    have = _semver_key(version)
    if have is None:
        return None
    try:
        for alternative in spec.split("||"):
            ok = True
            for op, bound in _npm_comparators(alternative):
                want = _semver_key(bound)
                ok = ok and {"<": have < want, "<=": have <= want, ">": have > want,
                             ">=": have >= want, "=": have == want}[op]
            # Like npm: a pre-release only matches if the range names one.
            if ok and have[3] == 0 and "-" not in alternative:
                ok = False
            if ok:
                return True
        return False
    except ValueError:
        return None
