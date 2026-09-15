"""Stage 7 — Ollama client for the GenAI narrative.

A thin, async wrapper around the Ollama REST API (``/api/generate`` and
``/api/tags``). Kept deliberately small and dependency-light (``httpx``,
already required by Stage 4) so the LLM path is easy to swap for any
OpenAI-compatible endpoint later.
"""

import httpx
from loguru import logger


class OllamaClientError(Exception):
    """Raised when Ollama cannot be reached or rejects the request."""


class OllamaClient:
    """Wrapper around a locally-running Ollama REST API."""

    def __init__(self, base_url: str, model: str, timeout: int = 30):
        self.base_url = (base_url or "").rstrip("/")
        self.model = model
        self.timeout = timeout

    async def generate(self, prompt: str, system_prompt: str = "") -> str:
        """Send a prompt to Ollama and return the generated text.

        Raises ``OllamaClientError`` on transport or API failures so the
        caller can fall back to the deterministic template narrative.
        """
        payload = {
            "model": self.model,
            "prompt": prompt,
            "system": system_prompt,
            "stream": False,
            "options": {
                "temperature": 0.2,   # Low temperature for factual output
                "top_p": 0.9,
                "num_predict": 800,   # Max tokens in response
            },
        }

        try:
            async with httpx.AsyncClient(timeout=self.timeout) as client:
                response = await client.post(
                    f"{self.base_url}/api/generate",
                    json=payload,
                )
                response.raise_for_status()
                result = response.json()
        except (httpx.HTTPError, ValueError) as e:
            raise OllamaClientError(f"Ollama generate failed: {e}") from e

        text = (result.get("response") or "").strip()
        if not text:
            raise OllamaClientError("Ollama returned an empty response")
        return text

    async def health_check(self) -> bool:
        """Return True if Ollama is reachable and the model is available."""
        try:
            async with httpx.AsyncClient(timeout=5) as client:
                response = await client.get(f"{self.base_url}/api/tags")
                response.raise_for_status()
                models = [m.get("name", "") for m in response.json().get("models", [])]
                return any(self.model in m for m in models)
        except Exception as e:  # noqa: BLE001 - health checks never raise
            logger.debug(f"Ollama health check failed: {e}")
            return False
