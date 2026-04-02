"""
LLM provider factory.

Reads LLM_PROVIDER env var (default: "bedrock") and returns a cached
singleton provider. Thread-safe via a module-level lock.

Supported values: bedrock | anthropic | groq | gemini | grok
"""

from __future__ import annotations

import os
import threading
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from butterfence.llm.base import BaseLLMProvider

_lock = threading.Lock()
_provider: "BaseLLMProvider | None" = None

_VALID_PROVIDERS = frozenset({"bedrock", "anthropic", "groq", "gemini", "grok"})


def _build_provider(name: str) -> "BaseLLMProvider":
    """Instantiate the correct provider class by name."""
    name = name.lower().strip()

    if name == "bedrock":
        from butterfence.llm.bedrock import BedrockProvider
        return BedrockProvider()

    if name == "anthropic":
        from butterfence.llm.anthropic import AnthropicProvider
        return AnthropicProvider()

    if name == "groq":
        from butterfence.llm.groq_provider import GroqProvider
        return GroqProvider()

    if name == "gemini":
        from butterfence.llm.gemini import GeminiProvider
        return GeminiProvider()

    if name == "grok":
        from butterfence.llm.grok import GrokProvider
        return GrokProvider()

    raise ValueError(
        f"Unknown LLM_PROVIDER '{name}'. "
        f"Choose one of: {', '.join(sorted(_VALID_PROVIDERS))}"
    )


def get_llm() -> "BaseLLMProvider":
    """
    Return the cached provider singleton.

    Call this every time you need a provider — it is cheap after first init.
    To reset (e.g. after LLM_PROVIDER changes at runtime), set factory._provider = None.
    """
    global _provider
    if _provider is None:
        with _lock:
            if _provider is None:          # double-checked locking
                name = os.environ.get("LLM_PROVIDER", "bedrock")
                _provider = _build_provider(name)
    return _provider


def reset_provider() -> None:
    """Force the factory to re-create the singleton on next get_llm() call."""
    global _provider
    with _lock:
        _provider = None
