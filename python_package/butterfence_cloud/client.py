"""
ButterfenceClient — remote HTTP client for the ButterFence Cloud API.

Calls POST /api/cli/scan on a running ButterFence server.
Supports both sync and async usage, repo-path and base64-zip modes.

Usage (sync)::

    from butterfence_cloud import ButterfenceClient

    client = ButterfenceClient(base_url="http://localhost:8000", api_key="dev")
    result = client.scan_directory("/path/to/repo")
    result = client.scan_file("/path/to/main.tf")

Usage (async)::

    async with ButterfenceClient(...) as client:
        result = await client.async_scan_directory("/path/to/repo")

Configuration via environment variables:
  BF_BASE_URL   — server URL (default: http://localhost:8000)
  BF_API_KEY    — API key
  BF_TIMEOUT    — request timeout in seconds (default: 30)
"""

from __future__ import annotations

import base64
import io
import logging
import os
import zipfile
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Shared dataclasses (also imported by engine.py to be DRY)
# ---------------------------------------------------------------------------

from butterfence_cloud.engine import Finding, ScanResult  # noqa: E402


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _zip_directory(path: Path) -> bytes:
    """Zip a directory tree in-memory and return bytes."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for file in path.rglob("*"):
            if file.is_file() and not any(
                part.startswith(".") for part in file.parts
            ):
                zf.write(file, file.relative_to(path))
    return buf.getvalue()


def _zip_file(path: Path) -> bytes:
    """Wrap a single file in a zip archive."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.write(path, path.name)
    return buf.getvalue()


def _parse_response(data: dict[str, Any]) -> ScanResult:
    """Convert a /api/cli/scan JSON response to a ScanResult."""
    findings = [
        Finding(
            severity=f.get("severity", "LOW"),
            title=f.get("title", ""),
            resource=f.get("resource", ""),
            fix=f.get("fix", ""),
            file=f.get("file", ""),
            line=f.get("line", 0),
            detail=f.get("detail", ""),
        )
        for f in data.get("findings", [])
    ]
    return ScanResult(
        findings=findings,
        total=data.get("total", len(findings)),
        critical_count=data.get("critical_count", 0),
        high_count=data.get("high_count", 0),
        elapsed_ms=data.get("elapsed_ms", 0),
    )


# ---------------------------------------------------------------------------
# ButterfenceClient
# ---------------------------------------------------------------------------

class ButterfenceClient:
    """
    HTTP client for the ButterFence Cloud API.

    Parameters
    ----------
    base_url : str
        Base URL of the ButterFence server, e.g. "http://localhost:8000".
        Falls back to the ``BF_BASE_URL`` environment variable.
    api_key : str
        API key used in the ``Authorization: Bearer <key>`` header.
        Falls back to ``BF_API_KEY`` env var.
    timeout : float
        HTTP timeout in seconds. Falls back to ``BF_TIMEOUT`` env var (default 30).
    """

    def __init__(
        self,
        base_url: str = "",
        api_key: str = "",
        timeout: float = 0.0,
    ) -> None:
        self.base_url = (
            (base_url or os.environ.get("BF_BASE_URL", "http://localhost:8000"))
            .rstrip("/")
        )
        self.api_key = api_key or os.environ.get("BF_API_KEY", "")
        self.timeout = timeout or float(os.environ.get("BF_TIMEOUT", "30"))
        self._scan_url = f"{self.base_url}/api/cli/scan"

    # ── headers ──────────────────────────────────────────────────────────────

    @property
    def _headers(self) -> dict[str, str]:
        h = {"Content-Type": "application/json"}
        if self.api_key:
            h["Authorization"] = f"Bearer {self.api_key}"
        return h

    # ── sync API ──────────────────────────────────────────────────────────────

    def scan_directory(self, path: str | Path, config: dict | None = None) -> ScanResult:
        """
        Scan a local directory by zipping it and sending to the server.

        Args:
            path:   Local directory path.
            config: Optional config dict forwarded to the API.

        Returns:
            ScanResult with findings sorted by severity.
        """
        p = Path(path)
        if not p.exists():
            raise FileNotFoundError(f"Directory not found: {path}")

        zip_bytes = _zip_directory(p) if p.is_dir() else _zip_file(p)
        zip_b64 = base64.b64encode(zip_bytes).decode()

        payload: dict[str, Any] = {"zip_b64": zip_b64, "config": config or {}}
        return self._post(payload)

    def scan_file(self, path: str | Path, config: dict | None = None) -> ScanResult:
        """
        Scan a single file (Terraform, CloudFormation, Python, etc.).

        Args:
            path:   Local file path.
            config: Optional config dict forwarded to the API.

        Returns:
            ScanResult with findings sorted by severity.
        """
        p = Path(path)
        if not p.exists():
            raise FileNotFoundError(f"File not found: {path}")

        zip_bytes = _zip_file(p)
        zip_b64 = base64.b64encode(zip_bytes).decode()

        payload: dict[str, Any] = {"zip_b64": zip_b64, "config": config or {}}
        return self._post(payload)

    def scan_repo_path(self, repo_path: str, config: dict | None = None) -> ScanResult:
        """
        Tell the server to scan a path that is locally accessible *to the server*.

        Useful when running ButterFence as a sidecar in the same environment.

        Args:
            repo_path: Absolute path on the server's filesystem.
            config:    Optional config dict.

        Returns:
            ScanResult.
        """
        payload: dict[str, Any] = {"repo_path": repo_path, "config": config or {}}
        return self._post(payload)

    def _post(self, payload: dict[str, Any]) -> ScanResult:
        """Internal: POST to /api/cli/scan and parse the response (sync)."""
        try:
            import httpx
        except ImportError as exc:
            raise ImportError(
                "httpx is required for ButterfenceClient. "
                "Install with: pip install httpx"
            ) from exc

        try:
            resp = httpx.post(
                self._scan_url,
                json=payload,
                headers=self._headers,
                timeout=self.timeout,
            )
            resp.raise_for_status()
            return _parse_response(resp.json())
        except httpx.HTTPStatusError as exc:
            logger.error("API error %s: %s", exc.response.status_code, exc.response.text)
            raise
        except httpx.RequestError as exc:
            logger.error("Connection error to %s: %s", self._scan_url, exc)
            raise

    # ── async API ─────────────────────────────────────────────────────────────

    async def async_scan_directory(
        self, path: str | Path, config: dict | None = None
    ) -> ScanResult:
        """Async version of scan_directory."""
        p = Path(path)
        if not p.exists():
            raise FileNotFoundError(f"Directory not found: {path}")
        zip_bytes = _zip_directory(p) if p.is_dir() else _zip_file(p)
        zip_b64 = base64.b64encode(zip_bytes).decode()
        payload: dict[str, Any] = {"zip_b64": zip_b64, "config": config or {}}
        return await self._async_post(payload)

    async def async_scan_file(
        self, path: str | Path, config: dict | None = None
    ) -> ScanResult:
        """Async version of scan_file."""
        p = Path(path)
        if not p.exists():
            raise FileNotFoundError(f"File not found: {path}")
        zip_bytes = _zip_file(p)
        zip_b64 = base64.b64encode(zip_bytes).decode()
        payload: dict[str, Any] = {"zip_b64": zip_b64, "config": config or {}}
        return await self._async_post(payload)

    async def _async_post(self, payload: dict[str, Any]) -> ScanResult:
        """Internal: POST to /api/cli/scan and parse the response (async)."""
        try:
            import httpx
        except ImportError as exc:
            raise ImportError("httpx is required: pip install httpx") from exc

        async with httpx.AsyncClient(timeout=self.timeout) as client:
            try:
                resp = await client.post(
                    self._scan_url, json=payload, headers=self._headers
                )
                resp.raise_for_status()
                return _parse_response(resp.json())
            except httpx.HTTPStatusError as exc:
                logger.error("API error %s: %s", exc.response.status_code, exc.response.text)
                raise
            except httpx.RequestError as exc:
                logger.error("Connection error: %s", exc)
                raise

    # ── context manager ───────────────────────────────────────────────────────

    async def __aenter__(self) -> "ButterfenceClient":
        return self

    async def __aexit__(self, *_: object) -> None:
        pass

    def __repr__(self) -> str:
        return f"ButterfenceClient(base_url={self.base_url!r})"
