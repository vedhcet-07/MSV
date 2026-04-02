"""Shared data types for ButterFence Cloud scanners."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class CloudFinding:
    """Unified finding emitted by all three cloud scanners (IaC, IAM, Code)."""

    type: str       # "iac" | "iam" | "code"
    severity: str   # "CRITICAL" | "HIGH" | "MEDIUM" | "LOW"
    resource: str   # e.g. "aws_s3_bucket.demo", "arn:aws:iam::123:policy/admin"
    title: str      # short human-readable title
    detail: str     # full explanation / evidence
    cvss: float     # CVSS v3.1 base score (0.0–10.0)
    fix: str        # one-line remediation (static default or AI-generated)
    file: str = ""  # source file path (IaC or code scan)
    line: int = 0   # line number in source file
    user_id: str = ""  # Supabase user UUID — set by API layer from JWT

    def to_dict(self) -> dict:
        """Serialise to a plain dict for JSON responses and DB inserts."""
        return {
            "type": self.type,
            "severity": self.severity,
            "resource": self.resource,
            "title": self.title,
            "detail": self.detail,
            "cvss": self.cvss,
            "fix": self.fix,
            "file": self.file,
            "line": self.line,
            "user_id": self.user_id,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "CloudFinding":
        """Deserialise from a plain dict (e.g. DB row)."""
        return cls(
            type=data.get("type", ""),
            severity=data.get("severity", "LOW"),
            resource=data.get("resource", ""),
            title=data.get("title", ""),
            detail=data.get("detail", ""),
            cvss=float(data.get("cvss", 0.0)),
            fix=data.get("fix", ""),
            file=data.get("file", ""),
            line=int(data.get("line", 0)),
            user_id=data.get("user_id", ""),
        )


# Severity ordering helpers
_SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}


def severity_rank(severity: str) -> int:
    """Return numeric rank for sorting (higher = more severe)."""
    return _SEVERITY_ORDER.get(severity.upper(), 0)


def sort_findings(findings: list[CloudFinding]) -> list[CloudFinding]:
    """Sort findings by severity descending, then CVSS descending."""
    return sorted(findings, key=lambda f: (severity_rank(f.severity), f.cvss), reverse=True)
