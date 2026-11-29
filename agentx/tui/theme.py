"""Palette and compact layout constants for the AgentX terminal UI.

The look follows the red-on-black cybersecurity terminal reference: a single
hot-red accent, neutral greys for chrome and one bright text colour.  Layout
values are intentionally small so the conversation stays the main surface.
"""

from __future__ import annotations

# Reference palette (sampled from the supplied mock-ups).
BG = "#000000"
SURFACE = "#0B0B0B"
SURFACE_ALT = "#292929"
BORDER = "#9A9A9A"
TEXT = "#F2F2F2"
MUTED = "#8C8C8C"
DIM = "#747474"
ACCENT = "#FF2D2D"
ACCENT_DARK = "#2A0A0A"
INFO_BLUE = "#003054"

# Severity colours: red for critical/high, warm tones for lower severity.
SEVERITY_COLORS = {
    "CRIT": f"bold {TEXT} on {ACCENT}",
    "HIGH": f"bold {ACCENT}",
    "MED": "bold #FFB000",
    "LOW": "bold #FFE600",
    "INFO": MUTED,
}

# Compact geometry (rows/columns), kept in one place for tests and CSS.
HEADER_HEIGHT = 1
FOOTER_HEIGHT = 1
PROMPT_HEIGHT = 1
SIDEBAR_WIDTH = 30
STATUS_MAX_HEIGHT = 11
SKILLS_MAX_HEIGHT = 7
TOOLS_MAX_HEIGHT = 6
FINDINGS_MIN_HEIGHT = 6
SKILLS_PREVIEW = 4
NARROW_WIDTH = 76
HERO_HEIGHT = 6
TINY_WIDTH = 78

__all__ = [
    "ACCENT",
    "ACCENT_DARK",
    "BG",
    "BORDER",
    "DIM",
    "FINDINGS_MIN_HEIGHT",
    "FOOTER_HEIGHT",
    "HEADER_HEIGHT",
    "HERO_HEIGHT",
    "INFO_BLUE",
    "MUTED",
    "NARROW_WIDTH",
    "PROMPT_HEIGHT",
    "SEVERITY_COLORS",
    "SIDEBAR_WIDTH",
    "SKILLS_MAX_HEIGHT",
    "SKILLS_PREVIEW",
    "STATUS_MAX_HEIGHT",
    "SURFACE",
    "SURFACE_ALT",
    "TEXT",
    "TINY_WIDTH",
    "TOOLS_MAX_HEIGHT",
]
