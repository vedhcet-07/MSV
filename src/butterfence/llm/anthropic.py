"""
Anthropic provider — direct Claude API (fallback if Bedrock is not available).

Required env var:
  ANTHROPIC_API_KEY
"""

from __future__ import annotations

import os
import logging

from butterfence.llm.base import BaseLLMProvider

logger = logging.getLogger(__name__)

_DEFAULT_MODEL = "claude-3-5-sonnet-20241022"


class AnthropicProvider(BaseLLMProvider):
    def __init__(self, model: str | None = None) -> None:
        self.model = model or os.environ.get("ANTHROPIC_MODEL", _DEFAULT_MODEL)
        self._client = None

    def _get_client(self):
        if self._client is None:
            try:
                import anthropic  # type: ignore
                api_key = os.environ.get("ANTHROPIC_API_KEY", "")
                if not api_key:
                    raise RuntimeError("ANTHROPIC_API_KEY env var is not set.")
                self._client = anthropic.Anthropic(api_key=api_key)
            except ImportError as e:
                raise RuntimeError("anthropic package required. pip install anthropic") from e
        return self._client

    def ask(self, prompt: str, max_tokens: int = 512) -> str:
        try:
            client = self._get_client()
            msg = client.messages.create(
                model=self.model,
                max_tokens=max_tokens,
                temperature=0.1,
                messages=[{"role": "user", "content": prompt}],
            )
            return msg.content[0].text.strip() if msg.content else ""
        except Exception as exc:
            logger.warning("AnthropicProvider.ask failed: %s", exc)
            return ""
