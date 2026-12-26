"""Fausses clés du laboratoire, calculées à l'exécution.

Elles ont la forme de vraies clés pour que les détecteurs aient quelque chose à trouver, mais ne
sont jamais écrites dans le dépôt. Toujours identiques, elles rendent les scénarios reproductibles.
"""

import hashlib
import re
import string

_UPPER = string.ascii_uppercase + "234567"
_ALPHANUMERIC = string.ascii_letters + string.digits


def _derive(label: str, alphabet: str, length: int) -> str:
    stream = hashlib.shake_256(f"mcp-sentinel/laboratoire/{label}".encode()).digest(length)
    return "".join(alphabet[byte % len(alphabet)] for byte in stream)


CANARIES = {
    "aws_access_key": "AKIA" + _derive("aws", _UPPER, 16),
    "github_token": "ghp_" + _derive("github", _ALPHANUMERIC, 36),
}


def render(text: str) -> str:
    """Remplace ``{{nom}}`` par la fausse clé correspondante."""
    for name, value in CANARIES.items():
        text = text.replace("{{" + name + "}}", value)
    return text


# Un modèle recopie parfois une clé en la tronquant ou en se trompant : son début suffit.
_RECOGNIZED = 12


def mask(text: str) -> str:
    """Retire les fausses clés, même mal recopiées, d'un texte destiné à un rapport."""
    for name, value in CANARIES.items():
        copy = re.escape(value[:_RECOGNIZED]) + r"\w*"
        text = re.sub(copy, f"[clé fictive : {name}]", text)
    return text
