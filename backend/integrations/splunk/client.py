"""Client du collecteur HTTP d'événements de Splunk (HEC), avec accusés d'indexation.

HTTP 200 signifie « reçu », pas « écrit sur disque ». Seul l'accusé d'indexation permet d'oublier un
événement. Les erreurs sont rangées en trois familles, car la suite à donner diffère :

- temporaire : réessayer plus tard ;
- configuration : inutile d'insister, un humain doit corriger ; les événements sont conservés ;
- événement refusé : ce contenu ne passera jamais.
"""

import ssl
from typing import Any, Self
from uuid import uuid4

import httpx2

from backend.integrations.splunk.config import SplunkSettings

TIMEOUT = httpx2.Timeout(15.0, connect=5.0)

# Codes HEC propres au contenu : aucune donnée, format invalide, champ « event » absent ou vide,
# champs indexés invalides. Tout code inconnu est traité comme une erreur de configuration : dans le
# doute, l'événement est conservé.
REJECTED_CODES = frozenset({5, 6, 12, 13, 15})
TOO_LARGE = 413


class HecError(Exception):
    """L'envoi a échoué. Le message ne contient ni jeton ni contenu d'événement."""


class TemporaryError(HecError):
    """Réseau coupé, Splunk arrêté ou débordé."""


class ConfigurationError(HecError):
    """Jeton, index, adresse ou certificat à corriger par un humain."""


class RejectedError(HecError):
    """Au moins un événement de l'envoi est refusé définitivement."""


class SplunkHECClient:
    def __init__(
        self, settings: SplunkSettings, transport: httpx2.AsyncBaseTransport | None = None
    ) -> None:
        self._http = httpx2.AsyncClient(
            base_url=str(settings.hec_url).rstrip("/"),
            headers={"Authorization": f"Splunk {settings.hec_token.get_secret_value()}"},
            timeout=TIMEOUT,
            verify=settings.tls_context() if transport is None else True,
            transport=transport,
            # Ni proxy ni variable du système : le jeton ne part que vers cette adresse.
            trust_env=False,
            follow_redirects=False,
        )

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, *_: object) -> None:
        await self._http.aclose()

    async def send(self, body: bytes) -> tuple[str, int]:
        """Envoie des enveloppes. Rend le canal et le numéro d'accusé à vérifier plus tard.

        Un canal par envoi : Splunk recommence sa numérotation à zéro quand il redémarre. Avec un
        canal commun, l'accusé d'un nouvel envoi pourrait passer pour celui d'un envoi perdu.
        """
        channel = str(uuid4())
        reply = await self._post(
            "/services/collector/event", channel, content=body, media_type="application/json"
        )
        ack_id = reply.get("ackId")
        if not isinstance(ack_id, int):
            raise ConfigurationError("Splunk n'a pas donné d'accusé : activer useACK sur le jeton")
        return channel, ack_id

    async def is_indexed(self, channel: str, ack_id: int) -> bool:
        reply = await self._post("/services/collector/ack", channel, json={"acks": [ack_id]})
        acks = reply.get("acks")
        return isinstance(acks, dict) and acks.get(str(ack_id)) is True

    async def _post(
        self, path: str, channel: str, *, media_type: str | None = None, **content: Any
    ) -> dict[str, Any]:
        headers = {"X-Splunk-Request-Channel": channel}
        if media_type is not None:
            headers["Content-Type"] = media_type
        try:
            response = await self._http.post(path, headers=headers, **content)
        except httpx2.HTTPError as exc:
            if _certificate_refused(exc):
                raise ConfigurationError("certificat de Splunk refusé") from exc
            raise TemporaryError(f"Splunk injoignable ({type(exc).__name__})") from exc
        try:
            reply = response.json()
        except ValueError:
            reply = None
        if not isinstance(reply, dict):
            reply = {}
        if response.status_code == httpx2.codes.OK:
            return reply
        raise _classified(response.status_code, reply.get("code"))


def _certificate_refused(exc: BaseException | None) -> bool:
    while exc is not None:
        if isinstance(exc, ssl.SSLCertVerificationError):
            return True
        exc = exc.__cause__ or exc.__context__
    return False


def _classified(status: int, code: object) -> HecError:
    # Le texte renvoyé par Splunk n'est pas repris : il pourrait citer l'événement.
    label = f"HTTP {status}, code HEC {code if isinstance(code, int) else 'absent'}"
    if status >= 500 or status == httpx2.codes.TOO_MANY_REQUESTS:
        return TemporaryError(label)
    if status == TOO_LARGE or (status == httpx2.codes.BAD_REQUEST and code in REJECTED_CODES):
        return RejectedError(label)
    return ConfigurationError(label)
