import re

# One constraint in a range spec such as ">= 1.0, < 2.0".
SPEC_PART = re.compile(r"\s*(<=|>=|<|>|=)\s*([^\s,<>=]+)\s*")


def normalise_name(ecosystem, name):
    if ecosystem == "PyPI":
        return re.sub(r"[-_.]+", "-", name).lower()  # PEP 503
    return name.lower()


def purl(ecosystem, name, version=None):
    name = normalise_name(ecosystem, name)
    if name.startswith("@"):
        name = "%40" + name[1:]
    text = f"pkg:{ecosystem.lower()}/{name}"
    if version:
        text += f"@{version}"
    return text


def parse_purl(text):
    """Return (ecosystem, name, version or None) for an npm/PyPI purl, else None."""
    m = re.fullmatch(r"pkg:(npm|pypi)/((?:%40|@)?[^@\s]+?)(?:@([^\s?#@]+))?", text, re.I)
    if not m:
        return None
    ecosystem = "npm" if m.group(1).lower() == "npm" else "PyPI"
    return ecosystem, m.group(2).replace("%40", "@"), m.group(3)


def fang(value):
    value = re.sub(r"^hxxp", "http", value.strip(), flags=re.I)
    return value.replace("[.]", ".").replace("(.)", ".").replace("[:]", ":")


def defang(value):
    value = re.sub(r"^http", "hxxp", value, flags=re.I)
    return value.replace(".", "[.]")


def _version_key(version):
    # Compares the numeric release part only; pre-release tags are ignored.
    release = re.split(r"[-+]", version, maxsplit=1)[0]
    key = [int(n) for n in re.findall(r"\d+", release)]
    while key and key[-1] == 0:  # so "2" and "2.0.0" compare equal
        key.pop()
    return tuple(key)


def version_matches(version, spec):
    """spec is "*", an exact version, or comma-separated constraints like ">= 1.0, < 2.0"."""
    if spec == "*":
        return True
    if spec[0] not in "<>=":
        return version == spec
    have = _version_key(version)
    for part in spec.split(","):
        op, bound = SPEC_PART.fullmatch(part).groups()
        want = _version_key(bound)
        ok = {"<": have < want, "<=": have <= want, ">": have > want,
              ">=": have >= want, "=": have == want}[op]
        if not ok:
            return False
    return True


def _bounds(spec):
    """Lower bounds as (version, exclusive) and upper bounds as (version, inclusive).
    Stored this way so max() of the lows and min() of the highs give the tightest pair."""
    if spec == "*":
        return [], []
    if spec[0] not in "<>=":
        spec = "= " + spec
    lows, highs = [], []
    for part in spec.split(","):
        op, bound = SPEC_PART.fullmatch(part).groups()
        key = _version_key(bound)
        if op in (">", ">=", "="):
            lows.append((key, op == ">"))
        if op in ("<", "<=", "="):
            highs.append((key, op != "<"))
    return lows, highs


def ranges_overlap(a, b):
    """True if some version could satisfy both specs."""
    a_lows, a_highs = _bounds(a)
    b_lows, b_highs = _bounds(b)
    lows, highs = a_lows + b_lows, a_highs + b_highs
    if not lows or not highs:
        return True
    low, high = max(lows), min(highs)
    return low[0] < high[0] or (low[0] == high[0] and not low[1] and high[1])


def osv_ranges_to_specs(ranges):
    specs = []
    for r in ranges:
        if r["type"] not in ("SEMVER", "ECOSYSTEM"):
            continue
        start = None
        for event in r["events"]:
            if "introduced" in event:
                start = event["introduced"]
                continue
            if "fixed" in event:
                end = f"< {event['fixed']}"
            elif "last_affected" in event:
                end = f"<= {event['last_affected']}"
            else:
                continue
            specs.append(end if start in (None, "0") else f">= {start}, {end}")
            start = None
        if start is not None:
            specs.append("*" if start == "0" else f">= {start}")
    return specs


def ghsa_range_to_specs(text):
    text = text.strip()
    if text in (">= 0", ">= 0.0.0", "*"):
        return ["*"]
    if text.startswith("= "):
        return [text[2:].strip()]
    return [text]
