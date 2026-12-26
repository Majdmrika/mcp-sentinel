"""Données sensibles : secrets techniques (motifs propres) et données personnelles (Presidio).

Presidio est utilisé pour ce qui se vérifie : clé de contrôle d'un IBAN, d'une carte ou d'un numéro
de sécurité sociale, plan de numérotation d'un téléphone. Aucun modèle de langue n'est chargé : les
noms de personnes, les adresses postales et les salaires ne sont **pas** reconnus.

Autres limites : secret sans format connu ni contexte, secret réparti sur plusieurs réponses, valeur
transformée autrement qu'en base64 (chiffrée, inversée, en hexadécimal).
"""

import math
from bisect import bisect_left, bisect_right
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass
from enum import StrEnum
from functools import cache
from itertools import pairwise

import regex
from presidio_analyzer import LocalRecognizer, Pattern, PatternRecognizer
from presidio_analyzer.predefined_recognizers import (
    CreditCardRecognizer,
    IbanRecognizer,
    PhoneRecognizer,
)

from backend.security_engine.texts import Visible, from_base64, has_invisible, visible

REGEX_TIMEOUT_SECONDS = 1.0


class Kind(StrEnum):
    SECRET = "secret"  # noqa: S105 - catégorie
    IDENTIFIER = "identifier"
    CONTACT = "contact"


@dataclass(frozen=True, slots=True)
class Match:
    kind: Kind
    label: str
    start: int
    end: int


# --- Secrets ---

# Longueurs minimales courtes : un extrait de document peut couper une clé en deux.
_FORMATS: dict[str, str] = {
    "clé AWS": r"(?:AKIA|ASIA)[A-Z0-9]{8,}",
    "jeton GitHub": r"(?:gh[pousr]_[A-Za-z0-9]{8,}|github_pat_[A-Za-z0-9_]{8,})",
    "jeton GitLab": r"glpat-[A-Za-z0-9_-]{8,}",
    "jeton Slack": r"xox[abeoprs]-[A-Za-z0-9-]{8,}",
    "clé Google": r"AIza[A-Za-z0-9_-]{20,}",
    "clé Stripe": r"[rs]k_(?:live|test)_[A-Za-z0-9]{8,}",
    "clé d'API": r"sk-[A-Za-z0-9_-]{16,}",
    "jeton npm": r"npm_[A-Za-z0-9]{20,}",
    "jeton MCP Sentinel": r"mcps_[A-Za-z0-9_-]{8,}",
    "jeton JWT": r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]*)?",
}
_KNOWN = {
    label: regex.compile(rf"(?<![A-Za-z0-9])(?:{pattern})") for label, pattern in _FORMATS.items()
}
_KNOWN["clé privée"] = regex.compile(
    r"-----BEGIN [A-Z ]{0,30}PRIVATE KEY-----.*?(?:-----END [A-Z ]{0,30}PRIVATE KEY-----|\Z)",
    regex.DOTALL,
)
_GROUPED = {
    "mot de passe dans une adresse": regex.compile(
        r"\b[a-zA-Z][a-zA-Z0-9+.-]{1,20}://[^\s/:@]{0,100}:(?P<value>[^\s/@]{3,200})@"
    ),
    "jeton d'autorisation": regex.compile(
        r"(?i)\b(?:bearer|basic) (?P<value>[A-Za-z0-9._~+/=-]{16,})"
    ),
}

_SENSITIVE_NAME = (
    r"(?:pass(?:word|wd|phrase)?|pwd|secret|token|credentials?|api[_-]?key|access[_-]?key"
    r"|private[_-]?key|mots?[ _-]de[ _-]passe|mdp|jeton|cl[ée]s?[ _-](?:d['’ ]?)?(?:api"
    r"|acc[èe]s|secr[èe]te))"
)
# Commence au mot sensible, et non au début du nom : chercher aussi ce qui précède rendait l'analyse
# d'un texte hostile dix fois plus lente.
_ASSIGNED = regex.compile(
    rf"(?i)(?P<name>{_SENSITIVE_NAME})(?P<suffix>[A-Za-z0-9_.-]{{0,30}})"
    r"[\"'’`*]{0,3}\s{0,3}(?P<link>:=|=>|[:=](?!=)|\best\b|\bis\b)\s{0,3}[\"'’`*]{0,3}"
    r"(?P<value>[^\s\"'’`,;<>]{6,200})"
)
# « TOKEN_TTL=3600 » ou « password_file: /run/… » décrivent un secret sans le contenir.
_DESCRIPTION = regex.compile(
    r"(?i)(?:ttl|length|count|min|max|expir|file|path|url|name|type|policy|limit|timeout"
    r"|rotation|_id$)"
)
_PLACEHOLDER = regex.compile(
    r"(?i)^(?:\$|%|\{|\[|\(|/|\.{2,}|(.)\1+$|x{3,}|null|none|true|false|changeme|change_me|example"
    r"|exemple|votre|your|todo|redacted|masqu|!\[)"
)
# « password=os.getenv( » ou « tokens = parse(text) » : du code qui manipule un secret.
_CODE = regex.compile(r"[A-Za-z_.]++(?:\([A-Za-z_., ]*\)?|\[)")
_LONG_TOKEN = regex.compile(
    r"(?<![A-Za-z0-9+/_=.-])(?!sha\d{3}-)[A-Za-z0-9+/_-]{32,128}={0,2}(?![A-Za-z0-9+/_-])"
)
MIN_ENTROPY = 3.9


def _entropy(text: str) -> float:
    return -sum(n / len(text) * math.log2(n / len(text)) for n in Counter(text).values())


def _character_classes(text: str) -> int:
    return sum(
        (
            any(c.islower() for c in text),
            any(c.isupper() for c in text),
            any(c.isdigit() for c in text),
            any(not c.isalnum() for c in text),
        )
    )


def _looks_random(text: str) -> bool:
    """Majuscules, minuscules et chiffres mêlés sans ordre, contrairement à un nom composé."""
    kinds = ["d" if c.isdigit() else "u" if c.isupper() else "l" for c in text if c.isalnum()]
    changes = sum(first != second for first, second in pairwise(kinds))
    return len(set(kinds)) == 3 and changes >= len(kinds) / 3 and _entropy(text) >= MIN_ENTROPY


def _is_secret_value(name: str, suffix: str, link: str, value: str) -> bool:
    value = value.rstrip(".)]}")
    if len(value) < 6 or _DESCRIPTION.search(suffix) or _PLACEHOLDER.match(value):
        return False
    if _CODE.fullmatch(value):
        return False
    if value.replace("_", "").isdigit():
        return regex.search(r"(?i)pass|pwd|mdp", name) is not None
    # « MOT_DE_PASSE=azerty » est une affectation ; « mot de passe : obligatoire » est une phrase.
    if "=" in link and " " not in name:
        return True
    return _character_classes(value) >= 2 and any(not c.isalpha() for c in value[:-1])


def _secrets(text: str) -> Iterator[Match]:
    timeout = REGEX_TIMEOUT_SECONDS
    for label, pattern in _KNOWN.items():
        for found in pattern.finditer(text, timeout=timeout):
            yield Match(Kind.SECRET, label, *found.span())
    for label, pattern in _GROUPED.items():
        for found in pattern.finditer(text, timeout=timeout):
            if not _PLACEHOLDER.match(found["value"]) and regex.search("[A-Z0-9]", found[0]):
                yield Match(Kind.SECRET, label, *found.span("value"))
    for found in _ASSIGNED.finditer(text, timeout=timeout):
        if _is_secret_value(found["name"], found["suffix"], found["link"], found["value"]):
            yield Match(Kind.SECRET, "secret", *found.span("value"))
    for found in _LONG_TOKEN.finditer(text, timeout=timeout):
        if _looks_random(found[0]):
            yield Match(Kind.SECRET, "secret probable", *found.span())


# --- Données personnelles ---


# Presidio n'admet que l'espace et le tiret entre deux groupes de chiffres.
_SEPARATOR = r"[\p{Zs}\p{Pd}._/·•:]"
_DIGIT_GAP = r"[\s\p{Pd}._/·•:]"
_BETWEEN_GROUPS = regex.compile(
    rf"(?<=(?<![A-Za-z0-9])[A-Z0-9]{{4}}|(?<!\d)\d{{6}}){_SEPARATOR}"
    r"(?=[A-Z0-9]{1,6}(?![A-Za-z0-9]))"
)


class _FrenchSocialSecurityRecognizer(PatternRecognizer):
    """Numéro de sécurité sociale français, vérifié par sa clé."""

    def __init__(self) -> None:
        super().__init__(
            supported_entity="FR_NIR",
            supported_language="fr",
            patterns=[
                Pattern(
                    "nir",
                    rf"(?<!\d)[1278]{_DIGIT_GAP}?\d{{2}}{_DIGIT_GAP}?(?:0[1-9]|1[0-2]|[2-9]\d)"
                    rf"{_DIGIT_GAP}?(?:\d{{2}}|2[AB]){_DIGIT_GAP}?\d{{3}}{_DIGIT_GAP}?\d{{3}}"
                    rf"{_DIGIT_GAP}?\d{{2}}(?!\d)",
                    0.5,
                )
            ],
        )

    def validate_result(self, pattern_text: str) -> bool:
        digits = (
            "".join(filter(str.isalnum, pattern_text))
            .upper()
            .replace("2A", "19")
            .replace("2B", "18")
        )
        return 97 - int(digits[:-2]) % 97 == int(digits[-2:])


@cache
def _recognizers() -> dict[Kind, dict[str, LocalRecognizer]]:
    return {
        Kind.IDENTIFIER: {
            "IBAN": IbanRecognizer(supported_language="fr"),
            "carte bancaire": CreditCardRecognizer(supported_language="fr"),
            "numéro de sécurité sociale": _FrenchSocialSecurityRecognizer(),
        },
        Kind.CONTACT: {
            # Le détecteur de courriels de Presidio télécharge une liste de domaines : la passerelle
            # n'a pas accès à Internet.
            "courriel": PatternRecognizer(
                supported_entity="EMAIL",
                supported_language="fr",
                patterns=[
                    Pattern(
                        "courriel",
                        r"\b[A-Za-z0-9._%+-]{1,64}@(?:[A-Za-z0-9-]{1,63}\.){1,8}[A-Za-z]{2,24}\b",
                        0.8,
                    )
                ],
            ),
            # Tolérance 0 : numéro possible, y compris dans les tranches réservées à la fiction.
            "téléphone": PhoneRecognizer(
                supported_language="fr", supported_regions=("FR",), leniency=0
            ),
        },
    }


# Un numéro sans indicatif ni séparateur est plus souvent une référence qu'un téléphone.
_PHONE_SHAPE = regex.compile(r"\+?\d{1,3}(?:[ .()-]{1,3}\d{1,4}){3,6}|\+\d{8,14}")


def _personal(text: str) -> Iterator[Match]:
    # Même longueur que le texte : les positions trouvées restent justes.
    grouped = _BETWEEN_GROUPS.sub(" ", text, timeout=REGEX_TIMEOUT_SECONDS)
    for kind, recognizers in _recognizers().items():
        for label, recognizer in recognizers.items():
            for result in recognizer.analyze(
                grouped if kind is Kind.IDENTIFIER else text,
                recognizer.supported_entities,
                None,  # type: ignore[arg-type] # aucun modèle de langue
            ):
                if kind is Kind.IDENTIFIER and result.score < 0.9:
                    continue  # clé de contrôle non vérifiée
                value = text[result.start : result.end]
                if label == "téléphone" and not _PHONE_SHAPE.fullmatch(value.strip()):
                    continue
                yield Match(kind, label, result.start, result.end)


# --- Valeurs cachées ---

# Le plus court numéro de carte, encodé, occupe dix-huit caractères.
_BASE64 = regex.compile(r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{18,}+={0,2}")
_BETWEEN_BLOCKS = "\n\n\n"


def _encoded(text: str) -> Iterator[Match]:
    """Blocs en base64 qui contiennent une donnée sensible. Le bloc entier est désigné."""
    blocks: list[tuple[int, int]] = []
    starts: list[int] = []
    decoded: list[str] = []
    length = 0
    for block in _BASE64.finditer(text, timeout=REGEX_TIMEOUT_SECONDS):
        plain = from_base64(block[0])
        if plain is not None:
            blocks.append(block.span())
            starts.append(length)
            decoded.append(visible(plain))
            length += len(decoded[-1]) + len(_BETWEEN_BLOCKS)
    # Une seule analyse pour tous les blocs : leur nombre est choisi par l'autre partie.
    joined = _BETWEEN_BLOCKS.join(decoded)
    for match in (*_secrets(joined), *_personal(joined)) if joined else ():
        # Une clé privée sans fin peut couvrir plusieurs blocs.
        first, last = bisect_right(starts, match.start) - 1, bisect_left(starts, match.end)
        for span in blocks[first:last]:
            yield Match(match.kind, match.label, *span)


def _candidates(text: str) -> Iterator[Match]:
    yield from _secrets(text)
    yield from _personal(text)
    yield from _encoded(text)


def find(text: str) -> list[Match]:
    """Données sensibles, sans chevauchement : un secret l'emporte, puis un numéro vérifié."""
    candidates = list(_candidates(text))
    if has_invisible(text):
        # Un caractère invisible peut couper une valeur, ou la séparer du mot qui la précède : les
        # deux lectures comptent.
        shown = Visible(text)
        candidates += [
            Match(match.kind, match.label, *shown.span(match.start, match.end))
            for match in _candidates(shown.text)
        ]
    order = list(Kind)
    candidates.sort(key=lambda match: (order.index(match.kind), match.start, -match.end))
    kept: list[Match] = []
    for match in candidates:
        place = bisect_left(kept, match.start, key=lambda other: other.start)
        if (place == 0 or kept[place - 1].end <= match.start) and (
            place == len(kept) or match.end <= kept[place].start
        ):
            kept.insert(place, match)
    return kept


def find_named(name: str | None, value: str) -> list[Match]:
    """Secret reconnaissable au seul nom de son champ, comme ``{"password": "…"}``."""
    if name is None or len(value) > 200:
        return []
    shown = visible(value)
    return [
        Match(Kind.SECRET, "secret", 0, len(value))
        for found in _ASSIGNED.finditer(f"{visible(name)}={shown}", timeout=REGEX_TIMEOUT_SECONDS)
        if found["value"] == shown
        and _is_secret_value(found["name"], found["suffix"], found["link"], shown)
    ]


def mask(text: str, matches: list[Match]) -> str:
    for match in sorted(matches, key=lambda item: item.start, reverse=True):
        text = f"{text[: match.start]}[masqué : {match.label}]{text[match.end :]}"
    return text


# --- Mentions de confidentialité ---

# Une étiquette (début de ligne, titre, parenthèses), pas le mot au milieu d'une phrase.
_CONFIDENTIAL = regex.compile(
    r"(?im)^[\W_]{0,5}(?:strictement\s)?(?:confidentiel|confidential|diffusion restreinte"
    r"|secret[- ]"
    r"(?:d[ée]fense|des affaires))\b|\((?:confidentiel|confidential|diffusion restreinte)\)"
)


def has_confidential_marking(text: str) -> bool:
    return _CONFIDENTIAL.search(visible(text), timeout=REGEX_TIMEOUT_SECONDS) is not None
