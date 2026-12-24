"""Comportement : écart entre la session et les sessions passées du même agent.

Statistiques simples, avec les valeurs comparées dans le constat. Ces règles aggravent un score,
mais leur total reste sous les seuils : une nouveauté ne suffit jamais à bloquer un agent.

Limites : rien n'est signalé avant ``MIN_SESSIONS`` sessions de référence, et un attaquant patient
peut habituer la référence à son activité.
"""

from collections.abc import Iterator

from backend.security_engine.findings import Call, Finding

MIN_SESSIONS = 5
MIN_CALLS = 10
DEVIATIONS = 3.0


def inspect(call: Call) -> Iterator[Finding]:
    reference = call.reference
    if reference is None or reference.sessions < MIN_SESSIONS or call.refusal is not None:
        return
    calls = call.history.calls + 1
    # Des sessions toutes identiques ont un écart type nul : un appel de plus n'est pas anormal.
    limit = reference.mean_calls + DEVIATIONS * max(reference.deviation_calls, 1.0)
    if calls >= MIN_CALLS and calls > limit:
        yield Finding(
            "BH-01",
            evidence={
                "calls": calls,
                "usual_calls": round(reference.mean_calls, 1),
                "deviation": round(reference.deviation_calls, 1),
                "reference_sessions": reference.sessions,
            },
        )
    if call.tool not in reference.tools:
        yield Finding("BH-02", evidence={"reference_sessions": reference.sessions})
    if call.sensitivity == "sensitive" and not reference.has_sensitive_reads:
        yield Finding("BH-03", evidence={"reference_sessions": reference.sessions})
