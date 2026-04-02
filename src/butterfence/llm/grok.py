"""
Grok (xAI) provider — uses OpenAI-compatible API endpoint.

Required env vars:
  GROK_API_KEY        (xAI API key)
  GROK_BASE_URL       (default https://api.x.ai/v1)
"""

from __future__ import annotations

import os
import logging

from butterfence.llm.base import BaseLLMProvider

logger = logging.getLogger(__name__)

_DEFAULT_BASE_URL = "https://api.x.ai/v1"
_DEFAULT_MODEL    = "grok-3-mini"


class GrokProvider(BaseLLMProvider):
    def __init__(self, model: str | None = None) -> None:
        self.model    = model or os.environ.get("GROK_MODEL", _DEFAULT_MODEL)
        self.base_url = os.environ.get("GROK_BASE_URL", _DEFAULT_BASE_URL)
        self._client  = None

    def _get_client(self):
        if self._client is None:
            try:
                from openai import OpenAI  # type: ignore
                api_key = os.environ.get("GROK_API_KEY", "")
                if not api_key:
                    raise RuntimeError("GROK_API_KEY env var is not set.")
                self._client = OpenAI(api_key=api_key, base_url=self.base_url)
            except ImportError as e:
                raise RuntimeError("openai package required. pip install openai") from e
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
            logger.warning("GrokProvider.ask failed: %s", exc)
            return ""
