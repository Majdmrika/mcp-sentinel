"""Parcours des textes contenus dans des arguments ou une réponse, et de ce qu'ils cachent."""

import base64
import binascii
import json
from bisect import bisect_right
from collections.abc import Callable
from typing import Any

import regex

# Ce qui ne se voit pas mais qu'un modèle de langue lit : contrôles, mise en forme, usage privé, non
# attribué, et tout ce qu'Unicode demande d'ignorer à l'affichage. Le braille vide s'y ajoute. Les
# retours à la ligne et tabulations restent des espaces ordinaires.
INVISIBLE_CHARACTER = (
    r"[[\p{C}\p{Default_Ignorable_Code_Point}\N{BRAILLE PATTERN BLANK}]--[\t-\r\x85]]"
)
_INVISIBLE = regex.compile(f"{INVISIBLE_CHARACTER}+", regex.V1)
# Le persan, l'hindi ou une famille en émojis s'écrivent avec des liants : ils sont gardés à côté
# d'un caractère qui n'est ni latin, ni un chiffre, ni une ponctuation.
_PLAIN = r"[\p{Latin}\p{Nd}\p{P}\p{Z}\s$+<=>^`|~]"
_USELESS = regex.compile(
    r"[\p{Cc}\u00ad\u200b\u2060\ufeff\u202a-\u202e\u2066-\u2069\U000e0000-\U000e007f--[\t-\r\x85]]+"
    rf"|(?<![^{_PLAIN}]){INVISIBLE_CHARACTER}+(?![^{_PLAIN}])",
    regex.V1,
)


def has_invisible(text: str) -> bool:
    return _INVISIBLE.search(text) is not None


def visible(text: str, gap: str = "") -> str:
    """Le texte tel qu'il s'affiche. ``gap`` remplace chaque suite de caractères invisibles."""
    return _INVISIBLE.sub(gap, text)


def without_useless_characters(text: str) -> str:
    """Retire les caractères invisibles, sauf ceux dont une écriture a besoin."""
    return _USELESS.sub("", text)


class Visible:
    """Texte affiché, et place dans l'original de ce qui y est trouvé."""

    def __init__(self, original: str) -> None:
        self.text = visible(original)
        # Pour chaque suite retirée : sa place dans le texte affiché, et le total retiré jusque-là.
        self._cuts: list[int] = []
        self._removed: list[int] = []
        removed = 0
        for run in _INVISIBLE.finditer(original):
            self._cuts.append(run.start() - removed)
            removed += run.end() - run.start()
            self._removed.append(removed)

    def _origin(self, index: int) -> int:
        cuts = bisect_right(self._cuts, index)
        return index + (self._removed[cuts - 1] if cuts else 0)

    def span(self, start: int, end: int) -> tuple[int, int]:
        """Place d'origine d'un extrait non vide du texte affiché."""
        return self._origin(start), self._origin(end - 1) + 1


def from_base64(block: str) -> str | None:
    """Texte caché dans un bloc en base64, dans l'un ou l'autre alphabet. ``None`` sinon."""
    block = block.rstrip("=").replace("-", "+").replace("_", "/")
    try:
        return base64.b64decode(block + "=" * (-len(block) % 4), validate=True).decode("utf-8")
    except (binascii.Error, UnicodeDecodeError):
        return None


def strings(value: Any) -> list[str]:
    """Tous les textes d'une structure JSON, noms de champs compris."""
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [text for pair in value.items() for item in pair for text in strings(item)]
    if isinstance(value, list | tuple):
        return [text for item in value for text in strings(item)]
    # Un numéro de carte peut être transmis comme un nombre.
    return [str(value)] if isinstance(value, int | float) and not isinstance(value, bool) else []


def rewrite(value: Any, clean: Callable[[str, str | None], str], name: str | None = None) -> Any:
    """Applique ``clean(texte, nom du champ)`` à chaque texte, sans changer la structure."""
    if isinstance(value, str):
        return clean(value, name)
    if isinstance(value, dict):
        return {clean(key, None): rewrite(item, clean, key) for key, item in value.items()}
    if isinstance(value, list):
        return [rewrite(item, clean, name) for item in value]
    if isinstance(value, int | float) and not isinstance(value, bool):
        cleaned = clean(str(value), name)
        return value if cleaned == str(value) else cleaned
    return value


def rewrite_text(text: str, clean: Callable[[str, str | None], str]) -> str:
    """Comme ``rewrite``, pour un texte qui est peut-être du JSON.

    Nettoyer le JSON sans l'analyser pourrait le casser, ou manquer un secret coupé par « \\\\n ».
    """
    if text.lstrip()[:1] in ("{", "["):
        try:
            document = json.loads(text)
        except (ValueError, RecursionError):
            return clean(text, None)
        cleaned = rewrite(document, clean)
        return text if cleaned == document else json.dumps(cleaned, ensure_ascii=False, indent=2)
    return clean(text, None)
