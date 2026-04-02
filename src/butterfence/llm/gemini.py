"""
Google Gemini provider.

Required env var:
  GEMINI_API_KEY
"""

from __future__ import annotations

import os
import logging

from butterfence.llm.base import BaseLLMProvider

logger = logging.getLogger(__name__)

_DEFAULT_MODEL = "gemini-1.5-flash"


class GeminiProvider(BaseLLMProvider):
    def __init__(self, model: str | None = None) -> None:
        self.model = model or os.environ.get("GEMINI_MODEL", _DEFAULT_MODEL)
        self._gen_model = None

    def _get_model(self):
        if self._gen_model is None:
            try:
                import google.generativeai as genai  # type: ignore
                api_key = os.environ.get("GEMINI_API_KEY", "")
                if not api_key:
                    raise RuntimeError("GEMINI_API_KEY env var is not set.")
                genai.configure(api_key=api_key)
                gen_config = genai.types.GenerationConfig(
                    temperature=0.1,
                    max_output_tokens=512,
                )
                self._gen_model = genai.GenerativeModel(
                    self.model, generation_config=gen_config
                )
            except ImportError as e:
                raise RuntimeError(
                    "google-generativeai package required. pip install google-generativeai"
                ) from e
        return self._gen_model

    def ask(self, prompt: str, max_tokens: int = 512) -> str:
        try:
            model = self._get_model()
            response = model.generate_content(prompt)
            return response.text.strip() if response.text else ""
        except Exception as exc:
            logger.warning("GeminiProvider.ask failed: %s", exc)
            return ""
