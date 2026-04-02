"""
butterfence-cloud — PyPI package skeleton.

Public exports:
  ButterfenceClient  — HTTP client for the ButterFence Cloud API
  LocalEngine        — local scanner (no server required; needs [engine] extra)
  ScanResult         — unified result dataclass returned by both client + engine
  Finding            — individual finding dataclass

Version follows semantic versioning. The package is intentionally kept
minimal so it can be installed in CI/CD pipelines without heavy deps.
"""

from __future__ import annotations

__version__ = "0.1.0"
__author__ = "ButterFence"
__license__ = "MIT"

from butterfence_cloud.client import ButterfenceClient
from butterfence_cloud.engine import LocalEngine, ScanResult, Finding

__all__ = [
    "ButterfenceClient",
    "LocalEngine",
    "ScanResult",
    "Finding",
    "__version__",
]
