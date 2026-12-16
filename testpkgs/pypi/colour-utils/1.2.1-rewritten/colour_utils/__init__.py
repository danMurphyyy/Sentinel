"""Small colour helpers. Harmless test package for the supply-chain monitor."""
__version__ = "1.1.0"


def hex_to_rgb(value):
    value = value.lstrip("#")
    return tuple(int(value[i:i + 2], 16) for i in (0, 2, 4))


def rgb_to_hex(rgb):
    return "#" + "".join(f"{c:02x}" for c in rgb)


def lighten(value, amount=0.1):
    r, g, b = hex_to_rgb(value)
    return rgb_to_hex(tuple(min(255, int(c + (255 - c) * amount)) for c in (r, g, b)))
from colour_utils.palettes import load_palette  # noqa: E402,F401
