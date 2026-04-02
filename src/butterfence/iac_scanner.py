"""
IaC (Infrastructure-as-Code) security scanner for ButterFence Cloud.

Supports:
  - Terraform (.tf) files — 8 rule categories
  - CloudFormation (.yaml / .yml / .json) files — 3 rule categories
  - Regex fallback for unknown formats

All functions return list[CloudFinding] — same type used by IAM reviewer
and code scanner so api/cloud_routes.py can handle them uniformly.

Usage::

    from butterfence.iac_scanner import scan_iac_file, scan_iac_directory

    findings = scan_iac_file(content, "main.tf")
    all_findings = scan_iac_directory(Path("infra/"))
"""

from __future__ import annotations

import json
import logging
import re
from pathlib import Path

from butterfence.cloud_types import CloudFinding

logger = logging.getLogger(__name__)


# ─── CVSS defaults per severity ───────────────────────────────────────────────

_CVSS = {"CRITICAL": 9.8, "HIGH": 8.0, "MEDIUM": 6.0, "LOW": 3.5}


def _f(
    type_: str,
    severity: str,
    resource: str,
    title: str,
    detail: str,
    fix: str,
    file: str = "",
    line: int = 0,
    cvss: float | None = None,
) -> CloudFinding:
    return CloudFinding(
        type=type_,
        severity=severity,
        resource=resource,
        title=title,
        detail=detail,
        cvss=cvss if cvss is not None else _CVSS.get(severity, 5.0),
        fix=fix,
        file=file,
        line=line,
    )


# ─── Terraform rules ──────────────────────────────────────────────────────────

# Compiled regex patterns reused across all scans
_TF_S3_PUBLIC_ACL = re.compile(
    r'\bacl\s*=\s*"(public-read|public-read-write|authenticated-read)"', re.I
)
_TF_S3_BLOCK_PUBLIC = re.compile(
    r'block_public_acls\s*=\s*(false|0)\s*\n|'
    r'block_public_policy\s*=\s*(false|0)\s*\n|'
    r'restrict_public_buckets\s*=\s*(false|0)',
    re.I,
)
# Detect S3 bucket that has NO public_access_block child resource referenced
_TF_RESOURCE_BLOCK = re.compile(
    r'resource\s+"(?P<rtype>[^"]+)"\s+"(?P<rname>[^"]+)"\s*\{(?P<body>[^}]*(?:{[^}]*}[^}]*)*)\}',
    re.DOTALL,
)
_TF_ENCRYPTION_MISSING = re.compile(
    r'storage_encrypted\s*=\s*(false|0)', re.I
)
_TF_DB_PUBLIC = re.compile(
    r'publicly_accessible\s*=\s*(true|1)', re.I
)
_TF_SG_SSH_OPEN = re.compile(
    r'from_port\s*=\s*22\b[^}]*cidr_blocks\s*=\s*\["0\.0\.0\.0/0"\]|'
    r'cidr_blocks\s*=\s*\["0\.0\.0\.0/0"\][^}]*from_port\s*=\s*22\b',
    re.DOTALL,
)
_TF_SG_RDP_OPEN = re.compile(
    r'from_port\s*=\s*3389\b[^}]*cidr_blocks\s*=\s*\["0\.0\.0\.0/0"\]|'
    r'cidr_blocks\s*=\s*\["0\.0\.0\.0/0"\][^}]*from_port\s*=\s*3389\b',
    re.DOTALL,
)
_TF_IAM_WILDCARD_ACTION = re.compile(
    r'Action\s*=\s*"\*"', re.I
)
_TF_IAM_WILDCARD_RESOURCE = re.compile(
    r'"Resource"\s*:\s*"\*"'
)
_TF_KMS_ROTATION = re.compile(
    r'enable_key_rotation\s*=\s*(false|0)', re.I
)
_TF_CLOUDTRAIL_LOG_VALIDATION = re.compile(
    r'enable_log_file_validation\s*=\s*(false|0)', re.I
)
_TF_CLOUDTRAIL_MULTI_REGION = re.compile(
    r'is_multi_region_trail\s*=\s*(false|0)', re.I
)
_TF_LAMBDA_URL_PUBLIC = re.compile(
    r'authorization_type\s*=\s*"NONE"', re.I
)
_TF_RDS_NO_DELETION_PROTECTION = re.compile(
    r'deletion_protection\s*=\s*(false|0)', re.I
)
_TF_RDS_NO_BACKUP = re.compile(
    r'backup_retention_period\s*=\s*0\b'
)
_TF_SKIP_FINAL_SNAPSHOT = re.compile(
    r'skip_final_snapshot\s*=\s*(true|1)', re.I
)


def _scan_terraform(content: str, filename: str) -> list[CloudFinding]:
    """Apply all Terraform rules to the file content."""
    findings: list[CloudFinding] = []
    lines = content.splitlines()

    def _line_of(pattern: re.Pattern, text: str) -> int:
        """Return 1-indexed line number of first match, or 0."""
        m = pattern.search(text)
        if not m:
            return 0
        return text[: m.start()].count("\n") + 1

    # ── Rule 1: S3 public ACL ────────────────────────────────────────────────
    if m := _TF_S3_PUBLIC_ACL.search(content):
        findings.append(_f(
            "iac", "CRITICAL", filename,
            "S3 bucket has public ACL",
            f"Found acl = \"{m.group(1)}\" — S3 object ACLs grant world-readable access.",
            "Remove the acl attribute or set acl = \"private\"",
            file=filename, line=_line_of(_TF_S3_PUBLIC_ACL, content),
        ))

    # ── Rule 2: S3 block public access disabled ───────────────────────────────
    for sub_pat_str, attr in [
        (r'block_public_acls\s*=\s*(false|0)', "block_public_acls"),
        (r'block_public_policy\s*=\s*(false|0)', "block_public_policy"),
        (r'restrict_public_buckets\s*=\s*(false|0)', "restrict_public_buckets"),
    ]:
        sub_pat = re.compile(sub_pat_str, re.I)
        if sub_pat.search(content):
            findings.append(_f(
                "iac", "CRITICAL", filename,
                f"S3 public access not blocked ({attr}=false)",
                f"Setting {attr}=false enables public access to S3 bucket contents.",
                f"Set {attr} = true in aws_s3_bucket_public_access_block",
                file=filename, line=_line_of(sub_pat, content),
            ))

    # ── Rule 3: Security group SSH open to world ───────────────────────────────
    if _TF_SG_SSH_OPEN.search(content):
        findings.append(_f(
            "iac", "CRITICAL", filename,
            "Security group allows SSH from 0.0.0.0/0",
            "Inbound SSH (port 22) is open to the entire internet — brute force risk.",
            "Restrict cidr_blocks to a known IP range, e.g. [\"10.0.0.0/8\"]",
            file=filename, line=_line_of(_TF_SG_SSH_OPEN, content), cvss=9.8,
        ))

    # ── Rule 4: Security group RDP open to world ───────────────────────────────
    if _TF_SG_RDP_OPEN.search(content):
        findings.append(_f(
            "iac", "CRITICAL", filename,
            "Security group allows RDP from 0.0.0.0/0",
            "Inbound RDP (port 3389) is open to the entire internet.",
            "Restrict cidr_blocks to a known IP range.",
            file=filename, line=_line_of(_TF_SG_RDP_OPEN, content), cvss=9.8,
        ))

    # ── Rule 5: IAM wildcard Action ───────────────────────────────────────────
    if _TF_IAM_WILDCARD_ACTION.search(content):
        findings.append(_f(
            "iac", "CRITICAL", filename,
            "IAM policy uses wildcard Action:*",
            "Action = \"*\" grants all AWS API actions — violates principle of least privilege.",
            "Replace Action:* with the specific actions required.",
            file=filename, line=_line_of(_TF_IAM_WILDCARD_ACTION, content), cvss=9.5,
        ))

    # ── Rule 6: IAM wildcard Resource ─────────────────────────────────────────
    if _TF_IAM_WILDCARD_RESOURCE.search(content):
        findings.append(_f(
            "iac", "HIGH", filename,
            "IAM policy uses wildcard Resource:*",
            "Resource: \"*\" applies permissions to all AWS resources in the account.",
            "Restrict Resource to specific ARNs where possible.",
            file=filename, line=_line_of(_TF_IAM_WILDCARD_RESOURCE, content), cvss=8.5,
        ))

    # ── Rule 7: RDS — publicly accessible ─────────────────────────────────────
    if _TF_DB_PUBLIC.search(content):
        findings.append(_f(
            "iac", "CRITICAL", filename,
            "RDS instance is publicly accessible",
            "publicly_accessible=true exposes the DB endpoint to the internet.",
            "Set publicly_accessible = false and use a VPC or bastion host.",
            file=filename, line=_line_of(_TF_DB_PUBLIC, content), cvss=9.8,
        ))

    # ── Rule 8: RDS — encryption disabled ─────────────────────────────────────
    if _TF_ENCRYPTION_MISSING.search(content):
        findings.append(_f(
            "iac", "HIGH", filename,
            "RDS storage encryption disabled",
            "storage_encrypted=false means database data is stored unencrypted at rest.",
            "Set storage_encrypted = true and specify kms_key_id if using SSE-KMS.",
            file=filename, line=_line_of(_TF_ENCRYPTION_MISSING, content), cvss=7.5,
        ))

    # ── Rule 9: KMS rotation disabled ─────────────────────────────────────────
    if _TF_KMS_ROTATION.search(content):
        findings.append(_f(
            "iac", "MEDIUM", filename,
            "KMS key rotation disabled",
            "enable_key_rotation=false means the key material is never rotated.",
            "Set enable_key_rotation = true.",
            file=filename, line=_line_of(_TF_KMS_ROTATION, content),
        ))

    # ── Rule 10: CloudTrail log validation off ────────────────────────────────
    if _TF_CLOUDTRAIL_LOG_VALIDATION.search(content):
        findings.append(_f(
            "iac", "HIGH", filename,
            "CloudTrail log file validation disabled",
            "enable_log_file_validation=false means log tampering cannot be detected.",
            "Set enable_log_file_validation = true.",
            file=filename, line=_line_of(_TF_CLOUDTRAIL_LOG_VALIDATION, content), cvss=7.0,
        ))

    # ── Rule 11: CloudTrail not multi-region ──────────────────────────────────
    if _TF_CLOUDTRAIL_MULTI_REGION.search(content):
        findings.append(_f(
            "iac", "MEDIUM", filename,
            "CloudTrail is not multi-region",
            "is_multi_region_trail=false means API calls in other regions are not logged.",
            "Set is_multi_region_trail = true.",
            file=filename, line=_line_of(_TF_CLOUDTRAIL_MULTI_REGION, content),
        ))

    # ── Rule 12: Lambda function URL with no auth ─────────────────────────────
    if _TF_LAMBDA_URL_PUBLIC.search(content):
        findings.append(_f(
            "iac", "HIGH", filename,
            "Lambda function URL has no authorization",
            "authorization_type=\"NONE\" makes the Lambda endpoint publicly invocable.",
            "Set authorization_type = \"AWS_IAM\" on aws_lambda_function_url.",
            file=filename, line=_line_of(_TF_LAMBDA_URL_PUBLIC, content), cvss=8.0,
        ))

    # ── Rule 13: RDS — no deletion protection ────────────────────────────────
    if _TF_RDS_NO_DELETION_PROTECTION.search(content):
        findings.append(_f(
            "iac", "MEDIUM", filename,
            "RDS deletion protection disabled",
            "deletion_protection=false allows the database to be deleted with a single API call.",
            "Set deletion_protection = true.",
            file=filename, line=_line_of(_TF_RDS_NO_DELETION_PROTECTION, content),
        ))

    # ── Rule 14: RDS — no backup ───────────────────────────────────────────────
    if _TF_RDS_NO_BACKUP.search(content):
        findings.append(_f(
            "iac", "MEDIUM", filename,
            "RDS automated backups disabled",
            "backup_retention_period=0 disables automated backups — no recovery point.",
            "Set backup_retention_period = 7 (or higher).",
            file=filename, line=_line_of(_TF_RDS_NO_BACKUP, content),
        ))

    # ── Rule 15: RDS — skip_final_snapshot ────────────────────────────────────
    if _TF_SKIP_FINAL_SNAPSHOT.search(content):
        findings.append(_f(
            "iac", "HIGH", filename,
            "RDS skips final snapshot on deletion",
            "skip_final_snapshot=true means no backup when the DB is deleted.",
            "Set skip_final_snapshot = false and specify final_snapshot_identifier.",
            file=filename, line=_line_of(_TF_SKIP_FINAL_SNAPSHOT, content), cvss=7.5,
        ))

    return findings


# ─── CloudFormation rules ─────────────────────────────────────────────────────

_CF_S3_PUBLIC = re.compile(
    r'BlockPublicAcls\s*:\s*(false|False|no)|'
    r'BlockPublicPolicy\s*:\s*(false|False|no)|'
    r'RestrictPublicBuckets\s*:\s*(false|False|no)',
    re.I,
)
_CF_RDS_PUBLIC = re.compile(
    r'PubliclyAccessible\s*:\s*(true|True|yes)', re.I
)
_CF_RDS_NO_ENCRYPTION = re.compile(
    r'StorageEncrypted\s*:\s*(false|False|no)', re.I
)
_CF_DELETION_POLICY_MISSING = re.compile(
    r'DeletionPolicy\s*:\s*Delete\b', re.I
)
_CF_IAM_WILDCARD = re.compile(
    r'Action\s*:\s*[\'"]?\*[\'"]?|'
    r'-\s*[\'"]?\*[\'"]?\s*\n', re.I
)
_CF_LAMBDA_URL_PUBLIC = re.compile(
    r'AuthorizationType\s*:\s*NONE\b', re.I
)


def _scan_cloudformation(content: str, filename: str) -> list[CloudFinding]:
    """Apply CloudFormation rules to YAML/JSON content."""
    findings: list[CloudFinding] = []

    def _line_of(pattern: re.Pattern, text: str) -> int:
        m = pattern.search(text)
        if not m:
            return 0
        return text[: m.start()].count("\n") + 1

    # ── CF Rule 1: S3 public access enabled ───────────────────────────────────
    for sub_str, attr in [
        (r'BlockPublicAcls\s*:\s*(false|False|no)', "BlockPublicAcls"),
        (r'BlockPublicPolicy\s*:\s*(false|False|no)', "BlockPublicPolicy"),
        (r'RestrictPublicBuckets\s*:\s*(false|False|no)', "RestrictPublicBuckets"),
    ]:
        sub = re.compile(sub_str, re.I)
        if sub.search(content):
            findings.append(_f(
                "iac", "CRITICAL", filename,
                f"CloudFormation S3 {attr}=false",
                f"Setting {attr}: false in PublicAccessBlockConfiguration exposes the bucket.",
                f"Set {attr}: true",
                file=filename, line=_line_of(sub, content), cvss=9.5,
            ))

    # ── CF Rule 2: RDS publicly accessible ────────────────────────────────────
    if _CF_RDS_PUBLIC.search(content):
        findings.append(_f(
            "iac", "CRITICAL", filename,
            "CloudFormation RDS is publicly accessible",
            "PubliclyAccessible: true exposes the database endpoint to the internet.",
            "Set PubliclyAccessible: false",
            file=filename, line=_line_of(_CF_RDS_PUBLIC, content), cvss=9.8,
        ))

    # ── CF Rule 3: RDS no encryption ─────────────────────────────────────────
    if _CF_RDS_NO_ENCRYPTION.search(content):
        findings.append(_f(
            "iac", "HIGH", filename,
            "CloudFormation RDS storage not encrypted",
            "StorageEncrypted: false stores database data unencrypted.",
            "Set StorageEncrypted: true",
            file=filename, line=_line_of(_CF_RDS_NO_ENCRYPTION, content), cvss=7.5,
        ))

    # ── CF Rule 4: Resource with DeletionPolicy: Delete ───────────────────────
    if _CF_DELETION_POLICY_MISSING.search(content):
        findings.append(_f(
            "iac", "MEDIUM", filename,
            "CloudFormation stack uses DeletionPolicy: Delete",
            "DeletionPolicy: Delete removes resources permanently on stack deletion.",
            "Change to DeletionPolicy: Retain or Snapshot for stateful resources.",
            file=filename, line=_line_of(_CF_DELETION_POLICY_MISSING, content),
        ))

    # ── CF Rule 5: IAM wildcard action in policy ──────────────────────────────
    if _CF_IAM_WILDCARD.search(content):
        findings.append(_f(
            "iac", "CRITICAL", filename,
            "CloudFormation IAM policy uses wildcard Action",
            "Action: \"*\" or Action: [\"*\"] grants all permissions — violates least privilege.",
            "Replace wildcard with specific actions required.",
            file=filename, line=_line_of(_CF_IAM_WILDCARD, content), cvss=9.5,
        ))

    # ── CF Rule 6: Lambda URL with no auth ────────────────────────────────────
    if _CF_LAMBDA_URL_PUBLIC.search(content):
        findings.append(_f(
            "iac", "HIGH", filename,
            "CloudFormation Lambda URL has no authorization",
            "AuthorizationType: NONE makes the Lambda function URL publicly invocable.",
            "Set AuthorizationType: AWS_IAM",
            file=filename, line=_line_of(_CF_LAMBDA_URL_PUBLIC, content), cvss=8.0,
        ))

    return findings


# ─── Regex fallback (any format) ──────────────────────────────────────────────

_FALLBACK_HARDCODED_KEY = re.compile(r'AKIA[0-9A-Z]{16}')
_FALLBACK_HARDCODED_SECRET = re.compile(r'(?i)(password|secret|api_key|token)\s*[=:]\s*["\'][^"\']{8,}["\']')
_FALLBACK_SSH_OPEN = re.compile(r'0\.0\.0\.0/0.*22|22.*0\.0\.0\.0/0', re.DOTALL)


def _scan_regex_fallback(content: str, filename: str) -> list[CloudFinding]:
    """Run basic secret / credential leak checks on any file."""
    findings: list[CloudFinding] = []

    def _line_of(pattern: re.Pattern, text: str) -> int:
        m = pattern.search(text)
        return text[: m.start()].count("\n") + 1 if m else 0

    if _FALLBACK_HARDCODED_KEY.search(content):
        findings.append(_f(
            "iac", "CRITICAL", filename,
            "Hardcoded AWS access key ID detected",
            "A string matching AKIA[0-9A-Z]{16} was found — likely an AWS access key.",
            "Remove the key from source and rotate it immediately via IAM.",
            file=filename, line=_line_of(_FALLBACK_HARDCODED_KEY, content), cvss=10.0,
        ))

    if m := _FALLBACK_HARDCODED_SECRET.search(content):
        findings.append(_f(
            "iac", "HIGH", filename,
            "Hardcoded credential or secret detected",
            f"Found literal assignment to sensitive field: {m.group()[:80]}",
            "Move secrets to AWS Secrets Manager or Supabase Vault.",
            file=filename, line=_line_of(_FALLBACK_HARDCODED_SECRET, content), cvss=8.5,
        ))

    return findings


# ─── Public API ───────────────────────────────────────────────────────────────

def scan_iac_file(content: str, filename: str) -> list[CloudFinding]:
    """
    Scan a single IaC file and return all findings.

    Dispatches to the correct scanner based on file extension:
    - .tf             → Terraform rules
    - .yaml / .yml    → CloudFormation rules (if it looks like CF)
    - .json           → CloudFormation JSON if it contains "AWSTemplateFormatVersion",
                        else regex fallback
    - anything else   → regex fallback (secrets / credential leak checks)
    """
    fname = filename.lower()

    if fname.endswith(".tf"):
        findings = _scan_terraform(content, filename)
        # Always also run secret leak detection on TF files
        findings += _scan_regex_fallback(content, filename)
        return findings

    if fname.endswith((".yaml", ".yml")):
        # Heuristic: CloudFormation YAML contains "AWSTemplateFormatVersion"
        # or "Resources:" at the top level
        if "AWSTemplateFormatVersion" in content or "Resources:" in content:
            return _scan_cloudformation(content, filename)
        return _scan_regex_fallback(content, filename)

    if fname.endswith(".json"):
        try:
            data = json.loads(content)
            if isinstance(data, dict) and (
                "AWSTemplateFormatVersion" in data or "Resources" in data
            ):
                return _scan_cloudformation(content, filename)
        except (json.JSONDecodeError, ValueError):
            pass
        return _scan_regex_fallback(content, filename)

    # Unknown format — run regex fallback
    return _scan_regex_fallback(content, filename)


def scan_iac_directory(directory: Path) -> list[CloudFinding]:
    """
    Walk *directory* recursively and scan all IaC files.

    File types scanned:
    - *.tf
    - *.yaml / *.yml
    - *.json

    Returns a combined, deduplicated list sorted by severity.
    Gracefully skips unreadable files.
    """
    from butterfence.cloud_types import sort_findings

    supported_suffixes = {".tf", ".yaml", ".yml", ".json"}
    findings: list[CloudFinding] = []
    scanned = 0

    for file_path in sorted(directory.rglob("*")):
        if not file_path.is_file():
            continue
        if file_path.suffix.lower() not in supported_suffixes:
            continue
        # Skip hidden directories (e.g. .terraform)
        if any(part.startswith(".") for part in file_path.parts):
            continue
        try:
            content = file_path.read_text(encoding="utf-8", errors="replace")
            file_findings = scan_iac_file(content, str(file_path))
            findings.extend(file_findings)
            scanned += 1
        except Exception as exc:
            logger.debug("Skipping unreadable file %s: %s", file_path, exc)

    logger.info("IaC scan: %d files scanned, %d findings", scanned, len(findings))
    return sort_findings(findings)
