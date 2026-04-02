"""
LocalEngine — run ButterFence scanners locally without a server.

Requires the [engine] extra:
  pip install "butterfence-cloud[engine]"
  (which pulls in the full butterfence>=0.4.0 package)

When used in offline/CI mode the engine imports directly from the
butterfence package installed in the same virtualenv.  No HTTP call
is made.

Usage::

    from butterfence_cloud import LocalEngine, ScanResult

    engine = LocalEngine()
    result = engine.scan_directory("/path/to/repo")
    result = engine.scan_file("/path/to/main.tf")
    result = engine.scan_content("resource ...", filename="infra.tf")
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Shared result types (also imported by client.py)
# ---------------------------------------------------------------------------

@dataclass
class Finding:
    """A single security finding returned by scanner or client."""
    severity: str       # CRITICAL | HIGH | MEDIUM | LOW
    title: str
    resource: str
    fix: str = ""
    file: str = ""
    line: int = 0
    detail: str = ""    # truncated to 200 chars by the API

    @property
    def is_critical(self) -> bool:
        return self.severity == "CRITICAL"

    @property
    def is_high(self) -> bool:
        return self.severity in ("CRITICAL", "HIGH")

    def to_dict(self) -> dict[str, Any]:
        return {
            "severity": self.severity,
            "title": self.title,
            "resource": self.resource,
            "fix": self.fix,
            "file": self.file,
            "line": self.line,
            "detail": self.detail,
        }

    def __str__(self) -> str:
        loc = f" ({self.file}:{self.line})" if self.file else ""
        return f"[{self.severity}] {self.title}{loc}"


@dataclass
class ScanResult:
    """Unified result returned by both LocalEngine and ButterfenceClient."""
    findings: list[Finding] = field(default_factory=list)
    total: int = 0
    critical_count: int = 0
    high_count: int = 0
    elapsed_ms: int = 0

    # ── convenience properties ────────────────────────────────────────────────

    @property
    def passed(self) -> bool:
        """True if no CRITICAL or HIGH findings."""
        return self.critical_count == 0 and self.high_count == 0

    @property
    def summary(self) -> str:
        return (
            f"{self.total} finding(s): "
            f"{self.critical_count} CRITICAL, {self.high_count} HIGH "
            f"({self.elapsed_ms}ms)"
        )

    def by_severity(self, severity: str) -> list[Finding]:
        return [f for f in self.findings if f.severity == severity]

    def to_dict(self) -> dict[str, Any]:
        return {
            "findings": [f.to_dict() for f in self.findings],
            "total": self.total,
            "critical_count": self.critical_count,
            "high_count": self.high_count,
            "elapsed_ms": self.elapsed_ms,
        }

    def __repr__(self) -> str:
        return f"ScanResult(total={self.total}, critical={self.critical_count}, high={self.high_count})"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_SEVERITY_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}


def _sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: _SEVERITY_RANK.get(f.severity, 0), reverse=True)


def _cloud_finding_to_finding(cf: Any) -> Finding:
    """Convert a butterfence.cloud_types.CloudFinding to a Finding dataclass."""
    return Finding(
        severity=cf.severity,
        title=cf.title,
        resource=cf.resource,
        fix=cf.fix,
        file=cf.file,
        line=cf.line,
        detail=cf.detail[:200],
    )


def _build_result(raw_findings: list[Any], elapsed_ms: int = 0) -> ScanResult:
    """Build a ScanResult from a list of CloudFinding objects (capped at 50)."""
    findings = [_cloud_finding_to_finding(f) for f in raw_findings[:50]]
    findings = _sort_findings(findings)
    critical = sum(1 for f in findings if f.severity == "CRITICAL")
    high = sum(1 for f in findings if f.severity == "HIGH")
    return ScanResult(
        findings=findings,
        total=len(findings),
        critical_count=critical,
        high_count=high,
        elapsed_ms=elapsed_ms,
    )


# ---------------------------------------------------------------------------
# LocalEngine
# ---------------------------------------------------------------------------

class LocalEngine:
    """
    Run ButterFence security scanners locally — no HTTP calls required.

    Requires: pip install "butterfence-cloud[engine]"
    which installs the main ``butterfence`` package.

    Parameters
    ----------
    max_findings : int
        Cap returned findings at this number (default 50).
    run_iam_mock : bool
        If True, always use IAM mock mode (default True; real AWS creds
        needed for live mode).
    """

    def __init__(
        self,
        max_findings: int = 50,
        run_iam_mock: bool = True,
    ) -> None:
        self.max_findings = max_findings
        self.run_iam_mock = run_iam_mock
        self._check_engine_installed()

    @staticmethod
    def _check_engine_installed() -> None:
        """Raise a clear error if butterfence isn't installed."""
        try:
            import butterfence  # noqa: F401
        except ImportError as exc:
            raise ImportError(
                "LocalEngine requires the 'butterfence' package. "
                "Install with: pip install \"butterfence-cloud[engine]\"\n"
                "or: pip install butterfence"
            ) from exc

    # ── Public scan methods ───────────────────────────────────────────────────

    def scan_directory(self, path: str | Path) -> ScanResult:
        """
        Recursively scan a directory for IaC misconfigurations.

        Walks all .tf, .yaml, .yml files and runs the IaC scanner.

        Args:
            path: Local directory path.

        Returns:
            ScanResult sorted by severity (CRITICAL first).
        """
        import time
        t0 = time.monotonic()
        p = Path(path)

        if not p.exists():
            raise FileNotFoundError(f"Directory not found: {path}")

        raw: list[Any] = []

        try:
            from butterfence.iac_scanner import scan_iac_directory  # type: ignore
            raw.extend(scan_iac_directory(p))
        except ImportError:
            logger.warning("IaC scanner not available (butterfence not installed)")
        except Exception as exc:
            logger.error("IaC directory scan failed: %s", exc)

        elapsed = int((time.monotonic() - t0) * 1000)
        return _build_result(raw[:self.max_findings], elapsed)

    def scan_file(self, path: str | Path) -> ScanResult:
        """
        Scan a single file (Terraform, CloudFormation, or Python source).

        Args:
            path: Local file path.

        Returns:
            ScanResult sorted by severity.
        """
        import time
        t0 = time.monotonic()
        p = Path(path)

        if not p.exists():
            raise FileNotFoundError(f"File not found: {path}")

        content = p.read_text(encoding="utf-8", errors="replace")
        result = self.scan_content(content, filename=p.name)
        result.elapsed_ms = int((time.monotonic() - t0) * 1000)
        return result

    def scan_content(self, content: str, *, filename: str = "upload.tf") -> ScanResult:
        """
        Scan raw file text content.

        Args:
            content:  File text to scan.
            filename: Virtual filename used to select the scanner
                      (.tf → Terraform, .yaml/.yml → CloudFormation, else regex).

        Returns:
            ScanResult sorted by severity.
        """
        import time
        t0 = time.monotonic()
        raw: list[Any] = []

        try:
            from butterfence.iac_scanner import scan_iac_file  # type: ignore
            raw = scan_iac_file(content, filename)
        except ImportError:
            logger.warning("IaC scanner not available")
        except Exception as exc:
            logger.error("IaC scan failed on %s: %s", filename, exc)

        elapsed = int((time.monotonic() - t0) * 1000)
        return _build_result(raw[:self.max_findings], elapsed)

    def review_iam(self, *, region: str = "us-east-1", mock: bool | None = None) -> ScanResult:
        """
        Run IAM privilege escalation + wildcard review.

        Args:
            region: AWS region to query (ignored in mock mode).
            mock:   Force mock mode. Defaults to ``self.run_iam_mock``.

        Returns:
            ScanResult with IAM findings.
        """
        import time
        t0 = time.monotonic()
        use_mock = self.run_iam_mock if mock is None else mock
        raw: list[Any] = []

        try:
            from butterfence.iam_reviewer import review_iam  # type: ignore
            raw = review_iam(region=region, mock=use_mock)
        except ImportError:
            logger.warning("IAM reviewer not available")
        except Exception as exc:
            logger.error("IAM review failed: %s", exc)

        elapsed = int((time.monotonic() - t0) * 1000)
        return _build_result(raw[:self.max_findings], elapsed)

    def scan_all(
        self,
        path: str | Path,
        *,
        include_iam: bool = True,
        iam_region: str = "us-east-1",
    ) -> ScanResult:
        """
        Run IaC directory scan + IAM review and merge results.

        Args:
            path:        Directory to scan for IaC files.
            include_iam: Also run IAM review (default True).
            iam_region:  AWS region for IAM (ignored in mock mode).

        Returns:
            Merged ScanResult sorted by severity.
        """
        import time
        t0 = time.monotonic()

        iac_result = self.scan_directory(path)
        all_findings = list(iac_result.findings)

        if include_iam:
            iam_result = self.review_iam(region=iam_region)
            all_findings.extend(iam_result.findings)

        all_findings = _sort_findings(all_findings)[: self.max_findings]
        critical = sum(1 for f in all_findings if f.severity == "CRITICAL")
        high = sum(1 for f in all_findings if f.severity == "HIGH")
        elapsed = int((time.monotonic() - t0) * 1000)

        return ScanResult(
            findings=all_findings,
            total=len(all_findings),
            critical_count=critical,
            high_count=high,
            elapsed_ms=elapsed,
        )

    def __repr__(self) -> str:
        return f"LocalEngine(max_findings={self.max_findings}, iam_mock={self.run_iam_mock})"
