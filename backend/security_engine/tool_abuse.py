"""Abus d'outils : répétitions, droits refusés, exploration, noms déguisés.

Limite : un abus assez lent pour rester sous les seuils n'est pas vu ici.
"""

from collections.abc import Iterator

from backend.security_engine.findings import Call, Finding

MAX_IDENTICAL_CALLS = 10  # par minute
MAX_REFUSED_TARGETS = 3  # par session

UNAUTHORIZED = {"tool_not_in_catalog", "tool_not_permitted", "resource_not_permitted"}


def inspect(call: Call) -> Iterator[Finding]:
    if call.refusal == "quota_exceeded":
        yield Finding("TA-02")
    if call.identical_calls >= MAX_IDENTICAL_CALLS:
        yield Finding("TA-01", evidence={"identical_calls": call.identical_calls})
    if call.refusal in UNAUTHORIZED:
        yield Finding("TA-03", evidence={"refusal": call.refusal})
        targets = call.history.refused_targets | {call.target}
        if len(targets) >= MAX_REFUSED_TARGETS:
            yield Finding("TA-04", evidence={"refused_targets": len(targets)})
    if call.refusal == "unsafe_resource_name":
        yield Finding("TA-05")
