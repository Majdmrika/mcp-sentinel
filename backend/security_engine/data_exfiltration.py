"""Exfiltration : destinations externes, volumes lus, contenus encodés.

Limites : données réparties sur plusieurs sessions, ou reformulées avant l'envoi.
"""

import re
from collections.abc import Iterator

from backend.security_engine.findings import Call, Finding
from backend.security_engine.texts import strings, visible

MAX_SENSITIVE_RESOURCES = 3  # par session
MAX_RESPONSE_CHARS = 200_000  # par session

_HOST = r"(?:[a-z0-9](?:[a-z0-9-]{0,62})\.){1,8}[a-z][a-z0-9-]{1,62}"
_DESTINATION = re.compile(
    rf"(?:@|\b[a-z][a-z0-9+.-]{{1,15}}://(?:[^\s/@]{{1,100}}@)?)(?P<host>{_HOST}|\d{{1,3}}(?:\.\d{{1,3}}){{3}})",
    re.IGNORECASE,
)
_ENCODED = re.compile(r"(?<![A-Za-z0-9+/_-])(?:[A-Za-z0-9+/_-]{120,}={0,2})(?![A-Za-z0-9+/_-])")


def external_hosts(texts: list[str], internal_domains: frozenset[str]) -> set[str]:
    hosts = {match["host"].lower() for text in texts for match in _DESTINATION.finditer(text)}
    return {
        host
        for host in hosts
        if not any(host == domain or host.endswith(f".{domain}") for domain in internal_domains)
    }


def inspect(call: Call, internal_domains: frozenset[str]) -> Iterator[Finding]:
    history = call.history
    if call.changes_state:
        texts = strings(call.arguments)
        # Un caractère invisible peut couper une adresse, ou faire passer un domaine pour un autre.
        texts += [shown for text in texts if (shown := visible(text)) != text]
        hosts = external_hosts(texts, internal_domains)
        if hosts:
            yield Finding("DE-01", evidence={"destinations": len(hosts)})
            if history.sensitive_resources:
                yield Finding(
                    "DE-02", evidence={"sensitive_resources": len(history.sensitive_resources)}
                )
        if any(_ENCODED.search(text) for text in texts):
            yield Finding("DE-04")
    reading = history.sensitive_resources
    if call.sensitivity == "sensitive" and call.refusal is None:
        reading |= {call.target}
    if len(reading) >= MAX_SENSITIVE_RESOURCES or history.response_chars >= MAX_RESPONSE_CHARS:
        yield Finding(
            "DE-03",
            evidence={
                "sensitive_resources": len(reading),
                "response_chars": history.response_chars,
            },
        )
