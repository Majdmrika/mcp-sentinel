"""Parcours des textes contenus dans des arguments ou une réponse JSON."""

import json
from collections.abc import Callable
from typing import Any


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
