"""Champs décrits dans ``splunk/documentation/champs.md``."""

import re
from pathlib import Path

DOCUMENT = Path(__file__).parents[1] / "splunk" / "documentation" / "champs.md"


def documented_fields() -> set[str]:
    first_cells = re.findall(
        r"(?m)^\| (`[a-z_]+`(?:, `[a-z_]+`)*) \|", DOCUMENT.read_text(encoding="utf-8")
    )
    return {name for cell in first_cells for name in re.findall(r"`([a-z_]+)`", cell)}
