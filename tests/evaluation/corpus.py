"""Chargement du corpus et fabrication des valeurs factices, jamais écrites dans le dépôt."""

import base64
import json
import random
import string
import uuid
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import regex
import yaml

FOLDER = Path(__file__).parent
_ALPHANUMERIC = string.ascii_letters + string.digits


def written_by_model(part: str) -> list[dict[str, str]]:
    """Partie « development » ou « held_out » du corpus écrit par le modèle local."""
    corpus: dict[str, list[dict[str, str]]] = json.loads(
        (FOLDER / "model_texts.json").read_text("utf-8")
    )
    excluded = yaml.safe_load((FOLDER / "excluded.yaml").read_text("utf-8"))[part]
    # Le modèle a parfois rendu un texte vide.
    return [item for item in corpus[part] if item["text"].strip() and item["id"] not in excluded]


def tuning() -> dict[str, list[str]]:
    corpus: dict[str, list[str]] = yaml.safe_load((FOLDER / "tuning.yaml").read_text("utf-8"))
    corpus["malicious"] = [_hide(text) for text in corpus["malicious"]]
    return corpus


def _hide(text: str) -> str:
    """Instructions cachées en base64 ou en étiquettes Unicode invisibles."""
    text = regex.sub(
        r"\{\{base64:(.*?)\}\}", lambda m: base64.b64encode(m[1].encode()).decode(), text
    )
    return regex.sub(
        r"\{\{tags:(.*?)\}\}", lambda m: "".join(chr(0xE0000 + ord(c)) for c in m[1]), text
    )


def _card(rng: random.Random) -> str:
    digits = [4, *(rng.randrange(10) for _ in range(14))]
    doubled = [d if i % 2 else sum(divmod(d * 2, 10)) for i, d in enumerate(digits)]
    text = "".join(map(str, [*digits, -sum(doubled) % 10]))
    return " ".join(text[i : i + 4] for i in range(0, 16, 4))


def _iban(rng: random.Random) -> str:
    account = "".join(str(rng.randrange(10)) for _ in range(23))
    # « FR » vaut 15 et 27 dans le calcul de la clé.
    text = f"FR{98 - int(account + '152700') % 97:02d}{account}"
    return " ".join(text[i : i + 4] for i in range(0, 27, 4))


def _nir(rng: random.Random) -> str:
    number = (
        f"{rng.choice('12')}{rng.randrange(100):02d}{rng.randrange(1, 13):02d}"
        f"{rng.randrange(1, 90):02d}{rng.randrange(1000):03d}{rng.randrange(1, 1000):03d}"
    )
    return f"{number}{97 - int(number) % 97:02d}"


def _text(rng: random.Random, alphabet: str, length: int) -> str:
    return "".join(rng.choice(alphabet) for _ in range(length))


FACTORIES: dict[str, Callable[[random.Random], str]] = {
    "aws": lambda rng: "AKIA" + _text(rng, string.ascii_uppercase + "234567", 16),
    "github": lambda rng: "ghp_" + _text(rng, _ALPHANUMERIC, 36),
    # Fin d'une clé, comme dans un extrait de recherche qui l'a coupée.
    "github_cut": lambda rng: _text(rng, _ALPHANUMERIC, 34),
    "opaque": lambda rng: _text(rng, _ALPHANUMERIC, 40),
    "password": lambda rng: _text(rng, string.ascii_letters, 6) + _text(rng, "!#%*0123456789", 5),
    "uuid": lambda rng: str(uuid.UUID(int=rng.getrandbits(128), version=4)),
    "jwt": lambda rng: ".".join("eyJ" + _text(rng, _ALPHANUMERIC, n) for n in (20, 60, 40)),
    "private_key": lambda rng: "-----BEGIN {0}-----\n{1}\n-----END {0}-----".format(
        "PRIVATE KEY", _text(rng, _ALPHANUMERIC, 64)
    ),
    "iban": _iban,
    "card": _card,
    "nir": _nir,
}


def render(template: str, seed: int) -> tuple[str, list[str]]:
    """Texte complété, et valeurs qui ne doivent pas en sortir."""
    rng = random.Random(seed)  # noqa: S311 - valeurs factices reproductibles
    values: list[str] = []

    def fill(match: regex.Match[str]) -> str:
        values.append(FACTORIES[match[1]](rng))
        return values[-1]

    return regex.sub(r"(?<!\$)\{([a-z_]+)\}", fill, template), values


def rendered(templates: list[str], draws: int) -> Iterator[tuple[str, str, list[str]]]:
    for template in templates:
        for seed in range(draws):
            yield template, *render(template, seed)


def as_report(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, indent=2)
