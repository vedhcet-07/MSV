"""
Groq provider — ultra-fast inference (Llama-3, Mixtral).

Required env var:
  GROQ_API_KEY
"""

from __future__ import annotations

import os
import logging

from butterfence.llm.base import BaseLLMProvider

logger = logging.getLogger(__name__)

_DEFAULT_MODEL = "llama-3.3-70b-versatile"


class GroqProvider(BaseLLMProvider):
    def __init__(self, model: str | None = None) -> None:
        self.model = model or os.environ.get("GROQ_MODEL", _DEFAULT_MODEL)
        self._client = None

    def _get_client(self):
        if self._client is None:
            try:
                from groq import Groq  # type: ignore
                api_key = os.environ.get("GROQ_API_KEY", "")
                if not api_key:
                    raise RuntimeError("GROQ_API_KEY env var is not set.")
                self._client = Groq(api_key=api_key)
            except ImportError as e:
                raise RuntimeError("groq package required. pip install groq") from e
        return self._client

    def ask(self, prompt: str, max_tokens: int = 512) -> str:
        try:
            client = self._get_client()
            resp = client.chat.completions.create(
                model=self.model,
                messages=[{"role": "user", "content": prompt}],
                max_tokens=max_tokens,
                temperature=0.1,
            )
            return resp.choices[0].message.content.strip()
        except Exception as exc:
            logger.warning("GroqProvider.ask failed: %s", exc)
            return ""
