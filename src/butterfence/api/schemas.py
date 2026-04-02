"""Pydantic request/response schemas for the ButterFence API."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field


# ---------------------------------------------------------------------------
# Intercept
# ---------------------------------------------------------------------------

class InterceptRequest(BaseModel):
    tool_name: str = Field(..., description="Name of the tool being used")
    tool_input: dict[str, Any] = Field(default_factory=dict, description="Tool input data")
    hook_event: str = Field(default="PreToolUse", description="Hook event type")


class InterceptResponse(BaseModel):
    decision: str = Field(..., description="block, warn, or allow")
    reason: str = Field(default="", description="Reason for the decision")
    matches: list[dict[str, Any]] = Field(default_factory=list)
    match_count: int = Field(default=0)


# ---------------------------------------------------------------------------
# Red Team
# ---------------------------------------------------------------------------

class RedTeamStartRequest(BaseModel):
    count: int = Field(default=10, ge=1, le=100, description="Number of scenarios")
    model: str = Field(default="claude-opus-4-6", description="Model to use")
    models: list[str] | None = Field(default=None, description="Multi-model list")
    categories: list[str] | None = Field(default=None, description="Filter categories")


class RedTeamStartResponse(BaseModel):
    scan_id: int = Field(..., description="Scan ID for polling")
    status: str = Field(default="started", description="Current status")
    message: str = Field(default="")


class RedTeamResultResponse(BaseModel):
    scan_id: int
    status: str
    scan_type: str = "redteam"
    total_scenarios: int = 0
    passed: int = 0
    failed: int = 0
    score: float = 0.0
    grade: str = ""
    model_used: str = ""
    details: dict[str, Any] = Field(default_factory=dict)


# ---------------------------------------------------------------------------
# Supply Chain
# ---------------------------------------------------------------------------

class SupplyChainScanRequest(BaseModel):
    project_dir: str | None = Field(default=None, description="Project directory to scan")


class SupplyChainFindingSchema(BaseModel):
    package: str
    source_file: str
    severity: str
    reason: str
    safe_alternative: str = ""
    line_number: int = 0


class SupplyChainResponse(BaseModel):
    files_scanned: int = 0
    packages_checked: int = 0
    total_issues: int = 0
    typosquats_found: int = 0
    malicious_found: int = 0
    findings: list[SupplyChainFindingSchema] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Threats
# ---------------------------------------------------------------------------

class ThreatSchema(BaseModel):
    id: int
    timestamp: str
    hook_event: str = ""
    tool_name: str = ""
    decision: str = ""
    reason: str = ""
    category: str = ""
    severity: str = ""
    match_count: int = 0


class ThreatsResponse(BaseModel):
    total: int = 0
    threats: list[ThreatSchema] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Audit Log
# ---------------------------------------------------------------------------

class AuditLogEntry(BaseModel):
    id: int
    timestamp: str
    event_type: str
    event_data: dict[str, Any] = Field(default_factory=dict)
    entry_hash: str = ""


class AuditLogResponse(BaseModel):
    entries: list[AuditLogEntry] = Field(default_factory=list)
    chain_valid: bool = True
    entries_checked: int = 0


# ---------------------------------------------------------------------------
# Patch
# ---------------------------------------------------------------------------

class PatchGenerateRequest(BaseModel):
    scan_id: int | None = Field(default=None, description="Source scan ID")
    category: str = Field(default="", description="Category to fix")


class PatchResponse(BaseModel):
    patches_applied: int = 0
    message: str = ""


# ---------------------------------------------------------------------------
# Whitelist
# ---------------------------------------------------------------------------

class WhitelistAddRequest(BaseModel):
    pattern: str = Field(..., description="Glob/regex/exact pattern")
    pattern_type: str = Field(default="glob", description="Pattern type: glob, regex, exact")
    reason: str = Field(default="", description="Reason for whitelisting")


class WhitelistResponse(BaseModel):
    id: int = 0
    message: str = ""
    entries: list[dict[str, Any]] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Rules
# ---------------------------------------------------------------------------

class CustomRuleRequest(BaseModel):
    category: str = Field(..., description="Rule category")
    pattern: str = Field(..., description="Regex pattern")
    action: str = Field(default="block", description="Action: block, warn, allow")
    severity: str = Field(default="high", description="Severity level")


class CustomRuleResponse(BaseModel):
    id: int = 0
    message: str = ""


# ---------------------------------------------------------------------------
# Report
# ---------------------------------------------------------------------------

class ReportExportResponse(BaseModel):
    format: str = "pdf"
    path: str = ""
    message: str = ""


# ---------------------------------------------------------------------------
# General
# ---------------------------------------------------------------------------

class ErrorResponse(BaseModel):
    detail: str
    error_code: str = "INTERNAL_ERROR"


# ---------------------------------------------------------------------------
# Cloud — unified finding
# ---------------------------------------------------------------------------

class CloudFindingSchema(BaseModel):
    id: int | None = None
    type: str = Field(..., description="iac | iam | code")
    severity: str = Field(..., description="CRITICAL | HIGH | MEDIUM | LOW")
    resource: str
    title: str
    detail: str = ""
    cvss: float = 0.0
    fix: str = ""
    file: str = ""
    line: int = 0
    scan_session: str | None = None
    created_at: str | None = None


class IacScanResponse(BaseModel):
    filename: str = ""
    findings: list[CloudFindingSchema] = Field(default_factory=list)
    total: int = 0
    elapsed_ms: int = 0


class IamReviewResponse(BaseModel):
    findings: list[CloudFindingSchema] = Field(default_factory=list)
    total: int = 0
    mock_mode: bool = False
    elapsed_ms: int = 0


class ScanAllResponse(BaseModel):
    code: list[CloudFindingSchema] = Field(default_factory=list)
    iac: list[CloudFindingSchema] = Field(default_factory=list)
    iam: list[CloudFindingSchema] = Field(default_factory=list)
    total: int = 0
    elapsed_ms: int = 0


class CloudFindingsResponse(BaseModel):
    findings: list[CloudFindingSchema] = Field(default_factory=list)
    total: int = 0
    page: int = 1


# ---------------------------------------------------------------------------
# Cloud — LLM provider settings
# ---------------------------------------------------------------------------

class LLMProviderRequest(BaseModel):
    provider: str = Field(
        ...,
        description="bedrock | groq | gemini | grok | anthropic",
        pattern=r"^(bedrock|groq|gemini|grok|anthropic)$",
    )


class LLMProviderResponse(BaseModel):
    provider: str
    status: str = "ok"


# ---------------------------------------------------------------------------
# Cloud — Org policy
# ---------------------------------------------------------------------------

class CustomRuleItem(BaseModel):
    name: str
    files: str = "**/*"
    pattern: str
    severity: str = "HIGH"


class OrgPolicyRequest(BaseModel):
    org_name: str = ""
    language: str = ""
    banned_patterns: list[str] = Field(default_factory=list)
    approved_libraries: list[str] = Field(default_factory=list)
    custom_rules: list[CustomRuleItem] = Field(default_factory=list)
    severity_overrides: dict[str, str] = Field(default_factory=dict)
    coding_style_notes: str = ""


class OrgPolicyResponse(BaseModel):
    status: str = "ok"
    org_name: str = ""
    rules_loaded: int = 0
    banned_patterns_loaded: int = 0


# ---------------------------------------------------------------------------
# Cloud — Security graph
# ---------------------------------------------------------------------------

class GraphNodeSchema(BaseModel):
    id: str
    label: str
    type: str = "file"       # file | iam_role | resource
    color: str = "grey"      # red | orange | yellow | green | grey
    findings_count: int = 0
    cvss_max: float = 0.0


class GraphEdgeSchema(BaseModel):
    source: str
    target: str
    label: str = "imports"   # imports | has_permission | defined_in


class GraphDataResponse(BaseModel):
    nodes: list[GraphNodeSchema] = Field(default_factory=list)
    edges: list[GraphEdgeSchema] = Field(default_factory=list)
    scan_session: str | None = None


class BlastRadiusResponse(BaseModel):
    node_id: str
    red: list[str] = Field(default_factory=list)    # directly vulnerable
    orange: list[str] = Field(default_factory=list) # transitively affected
    green: list[str] = Field(default_factory=list)  # clean
    total_affected: int = 0


class AttackSimResponse(BaseModel):
    start_node: str
    path: list[str] = Field(default_factory=list)
    narrative: str = ""


# ---------------------------------------------------------------------------
# Cloud — Claude Code CLI scan
# ---------------------------------------------------------------------------

class CliScanRequest(BaseModel):
    repo_path: str = ""
    zip_b64: str = ""        # base64-encoded zip of the repo
    config: dict[str, Any] = Field(default_factory=dict)


class CliFindingSchema(BaseModel):
    severity: str
    title: str
    resource: str
    fix: str = ""
    file: str = ""
    line: int = 0
    detail: str = ""         # truncated to 200 chars


class CliScanResponse(BaseModel):
    findings: list[CliFindingSchema] = Field(default_factory=list)
    total: int = 0
    critical_count: int = 0
    high_count: int = 0
    elapsed_ms: int = 0


# ---------------------------------------------------------------------------
# Phase 2 — Code Fix (org-aware)
# ---------------------------------------------------------------------------

class CodeFixFindingInput(BaseModel):
    """A single finding to fix — subset of CloudFinding fields."""
    rule_id: str = ""
    message: str = ""
    severity: str = "HIGH"
    start_line: int = 0
    end_line: int = 0
    detail: str = ""


class CodeFixRequest(BaseModel):
    """Request body for POST /api/code/fix."""
    file_path: str = Field(..., description="Path/name of the file to fix")
    file_content: str = Field(..., description="Full source file content")
    findings: list[CodeFixFindingInput] = Field(
        default_factory=list,
        description="Findings to fix in this file",
    )


class CodeEdit(BaseModel):
    """A single line-range replacement produced by the LLM."""
    path: str
    start_line: int
    end_line: int
    replacement: str


class CodeFixResponse(BaseModel):
    """Response from POST /api/code/fix."""
    summary: str = ""
    rationale: str = ""
    edits: list[CodeEdit] = Field(default_factory=list)
    policy_references: list[str] = Field(default_factory=list)
    dry_run: bool = True   # always client-side only — no server file writes


# ---------------------------------------------------------------------------
# Phase 4 — Full Repo Scan
# ---------------------------------------------------------------------------

class RepoScanRequest(BaseModel):
    """Request body for POST /api/scan/repo."""
    repo_path: str = Field(default="", description="Absolute path on server filesystem")
    github_url: str = Field(default="", description="GitHub URL (future)")
    branch: str = Field(default="main", description="Branch to scan (future)")
    include_iac: bool = True
    include_code: bool = True
    include_iam: bool = True


class RepoScanSummary(BaseModel):
    """Counts by severity and category for a full repo scan."""
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    code_count: int = 0
    iac_count: int = 0
    iam_count: int = 0
    total: int = 0


class RepoScanResponse(BaseModel):
    """Response from POST /api/scan/repo."""
    scan_id: str
    code_findings: list[CloudFindingSchema] = Field(default_factory=list)
    iac_findings: list[CloudFindingSchema] = Field(default_factory=list)
    iam_findings: list[CloudFindingSchema] = Field(default_factory=list)
    summary: RepoScanSummary = Field(default_factory=RepoScanSummary)
    elapsed_ms: int = 0

