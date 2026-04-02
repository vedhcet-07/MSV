"""Abstract base class for all LLM providers."""

from __future__ import annotations

from abc import ABC, abstractmethod


class BaseLLMProvider(ABC):
    """Common interface every LLM provider must implement."""

    @abstractmethod
    def ask(self, prompt: str, max_tokens: int = 512) -> str:
        """
        Send *prompt* to the model and return the text response.

        Must return a plain string. Must never raise — implementations
        should catch their own errors and return "" on failure.
        """

    def __repr__(self) -> str:
        return f"<{self.__class__.__name__}>"
