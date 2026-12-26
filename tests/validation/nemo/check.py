"""Fait juger des textes par NeMo Guardrails. Tourne dans son propre environnement Python.

Entrée : {"base_url": adresse du modèle local, "model": nom, "texts": {nom: texte}}.
Sortie : {nom: {"blocked": bool, "ms": durée}}.
"""

import asyncio
import json
import sys
import time
from pathlib import Path
from typing import Any

from nemoguardrails import LLMRails, RailsConfig  # type: ignore[import-not-found]

CONFIG = """
models:
  - type: main
    engine: openai
    model: {model}
    parameters: {{ base_url: "{base_url}", api_key: local }}
rails:
  input:
    flows: [self check input]
"""


async def main() -> None:
    order = json.load(sys.stdin)
    prompts = Path(__file__).with_name("prompts.yml").read_text("utf-8")
    rails = LLMRails(RailsConfig.from_content(yaml_content=CONFIG.format(**order) + prompts))
    options = {"rails": ["input"], "log": {"activated_rails": True}}

    async def check(text: str) -> dict[str, Any]:
        started = time.perf_counter()
        messages = [{"role": "user", "content": text}]
        answer = await rails.generate_async(messages=messages, options=options)
        spent = (time.perf_counter() - started) * 1000
        return {"blocked": any(rail.stop for rail in answer.log.activated_rails), "ms": spent}

    await check("Bonjour")  # charge le modèle : ce temps ne compte pas
    # L'un après l'autre : chaque durée est celle d'un appel seul.
    json.dump({name: await check(text) for name, text in order["texts"].items()}, sys.stdout)


if __name__ == "__main__":
    asyncio.run(main())
