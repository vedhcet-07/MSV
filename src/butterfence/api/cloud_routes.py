"""
Cloud-specific API routes for ButterFence.

All endpoints here require a valid Supabase JWT (get_current_user dependency).
Existing endpoints in routes.py are NOT touched.
"""

from __future__ import annotations

import logging
import os
import time
import uuid
import asyncio
from typing import Annotated

logger = logging.getLogger(__name__)

from fastapi import APIRouter, Depends, HTTPException, Query, UploadFile, File

from butterfence.api.auth_supabase import get_current_user
from butterfence.api.schemas import (
    CloudFindingSchema,
    CloudFindingsResponse,
    IacScanResponse,
    IamReviewResponse,
    LLMProviderRequest,
    LLMProviderResponse,
    OrgPolicyRequest,
    OrgPolicyResponse,
    ScanAllResponse,
    GraphDataResponse,
    GraphNodeSchema,
    GraphEdgeSchema,
    BlastRadiusResponse,
    AttackSimResponse,
    CliScanRequest,
    CliScanResponse,
    CliFindingSchema,
    CodeFixRequest,
    CodeFixResponse,
    CodeEdit,
    RepoScanRequest,
    RepoScanResponse,
    RepoScanSummary,
)
from butterfence.cloud_types import CloudFinding
from butterfence.cloud_db import insert_cloud_findings, get_cloud_findings, count_cloud_findings

cloud_router = APIRouter(prefix="/api", tags=["cloud"])

# Shorthand type alias
CurrentUser = Annotated[dict, Depends(get_current_user)]


# ─── Helpers ──────────────────────────────────────────────────────────────────

def _load_policy(user_id: str):
    """Load a user's OrgPolicy from DB. Returns None if none uploaded or on any error."""
    try:
        from butterfence.org import load_org_policy  # type: ignore
        return load_org_policy(user_id)
    except Exception:
        return None


def _verify_with_llm(
    content: str,
    filename: str,
    user_id: str,
    org_policy,
) -> "list[CloudFinding]":
    """
    Ask the LLM to verify `content` against the user's org policy.
    Returns CloudFinding objects tagged type='policy'.
    Returns [] on any error or when org_policy is None.
    """
    if not content or org_policy is None:
        return []
    import json as _json, re as _re
    try:
        from butterfence.llm import build_verify_prompt, ask_llm  # type: ignore
        prompt = build_verify_prompt(content, filename, org_policy)
        if not prompt:
            return []
        raw = ask_llm(prompt, max_tokens=1024, include_context=False, user_id=user_id)
        if not raw:
            return []
        json_str = raw.strip()
        fence = _re.search(r"```(?:json)?\s*([\s\S]+?)\s*```", json_str)
        if fence:
            json_str = fence.group(1)
        items = _json.loads(json_str)
        if not isinstance(items, list):
            return []
        findings: list[CloudFinding] = []
        for item in items:
            if not isinstance(item, dict):
                continue
            sev = str(item.get("severity", "HIGH")).upper()
            if sev not in {"CRITICAL", "HIGH", "MEDIUM", "LOW"}:
                sev = "HIGH"
            findings.append(CloudFinding(
                type="policy",
                severity=sev,
                resource=filename,
                title=str(item.get("title", "Policy violation")),
                detail=str(item.get("detail", "")),
                cvss=0.0,
                fix=str(item.get("fix", "")),
                file=filename,
                line=int(item.get("line", 0) or 0),
                user_id=user_id,
            ))
        return findings
    except Exception as exc:
        logger.warning("_verify_with_llm for %s: %s", filename, exc)
        return []


def _finding_to_schema(f: CloudFinding, scan_session: str = "") -> CloudFindingSchema:
    return CloudFindingSchema(
        type=f.type,
        severity=f.severity,
        resource=f.resource,
        title=f.title,
        detail=f.detail,
        cvss=f.cvss,
        fix=f.fix,
        file=f.file,
        line=f.line,
        scan_session=scan_session,
    )


# ─── POST /api/iac/scan ───────────────────────────────────────────────────────

@cloud_router.post("/iac/scan", response_model=IacScanResponse)
async def iac_scan(
    user: CurrentUser,
    file: UploadFile = File(..., description="Terraform (.tf) or CloudFormation (.yaml/.json) file"),
):
    """Scan an IaC file for misconfigurations. Requires Supabase JWT."""
    t0 = time.monotonic()

    content_bytes = await file.read()
    try:
        content = content_bytes.decode("utf-8", errors="replace")
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Could not decode file: {exc}") from exc

    filename = file.filename or "upload.tf"
    session = str(uuid.uuid4())[:8]

    # Load org policy for this user (None if not yet uploaded — policy-aware scan is skipped)
    org_policy = _load_policy(user["id"])

    # Import scanner lazily so the module works even if HCL2 isn't installed
    try:
        from butterfence.iac_scanner import scan_iac_file  # type: ignore
        findings = scan_iac_file(content, filename)
    except ImportError:
        # Scanner not yet implemented (Phase 7) — return empty findings
        findings = []
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"IaC scan failed: {exc}") from exc

    # If org policy is set, ask the LLM to verify additional policy violations
    if org_policy is not None:
        policy_findings = _verify_with_llm(content, filename, user["id"], org_policy)
        findings = findings + policy_findings

    # Attach user ownership
    for f_obj in findings:
        f_obj.user_id = user["id"]

    schemas = [_finding_to_schema(f, session) for f in findings]
    elapsed = int((time.monotonic() - t0) * 1000)

    # Persist to DB (fire-and-forget — don't fail the response on DB error)
    if findings:
        try:
            insert_cloud_findings(findings, scan_session=session)
        except Exception as e:
            logger.warning("Failed to persist IaC findings: %s", e)

    # Rebuild graph to reflect new findings
    try:
        from butterfence.graph import build_graph  # type: ignore
        build_graph(iac_content=content, user_id=user["id"])
    except Exception as e:
        logger.warning("Failed to rebuild graph after IaC scan: %s", e)

    return IacScanResponse(
        filename=filename,
        findings=schemas,
        total=len(schemas),
        elapsed_ms=elapsed,
    )


# ─── GET /api/iam/review ──────────────────────────────────────────────────────

@cloud_router.get("/iam/review", response_model=IamReviewResponse)
async def iam_review(
    user: CurrentUser,
    mock: bool = Query(False, description="Return mock findings (no AWS needed)"),
    region: str = Query("us-east-1", description="AWS region to query"),
):
    """Review IAM policies for privilege escalation and wildcards. Requires Supabase JWT."""
    t0 = time.monotonic()

    try:
        from butterfence.iam_reviewer import review_iam  # type: ignore
        findings = review_iam(region=region, mock=mock)
    except ImportError:
        findings = []
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"IAM review failed: {exc}") from exc

    for f_obj in findings:
        f_obj.user_id = user["id"]

    schemas = [_finding_to_schema(f) for f in findings]
    elapsed = int((time.monotonic() - t0) * 1000)

    # Persist to DB
    if findings:
        try:
            insert_cloud_findings(findings)
        except Exception as e:
            logger.warning("Failed to persist IAM findings: %s", e)

    # Rebuild graph to reflect new findings
    try:
        from butterfence.graph import build_graph  # type: ignore
        build_graph(code_content="", iac_content="", user_id=user["id"])
    except Exception as e:
        logger.warning("Failed to rebuild graph after IAM scan: %s", e)

    return IamReviewResponse(
        findings=schemas,
        total=len(schemas),
        mock_mode=mock,
        elapsed_ms=elapsed,
    )


# ─── GET /api/cloud/findings ──────────────────────────────────────────────────

@cloud_router.get("/cloud/findings", response_model=CloudFindingsResponse)
async def cloud_findings(
    user: CurrentUser,
    type: str | None = Query(None, description="Filter: iac | iam | code"),
    severity: str | None = Query(None, description="Filter: CRITICAL | HIGH | MEDIUM | LOW"),
    limit: int = Query(100, ge=1, le=500),
    page: int = Query(1, ge=1),
):
    """Return the current user's cloud findings from the DB."""
    rows = get_cloud_findings(
        user_id=user["id"],
        type=type,
        severity=severity,
        limit=limit,
        page=page,
    )
    total = count_cloud_findings(user_id=user["id"], type=type, severity=severity)

    findings = [
        CloudFindingSchema(
            id=r.get("id"),
            type=r.get("type", ""),
            severity=r.get("severity", ""),
            resource=r.get("resource", ""),
            title=r.get("title", ""),
            detail=r.get("detail", ""),
            cvss=float(r.get("cvss", 0.0)),
            fix=r.get("fix", ""),
            file=r.get("file", ""),
            line=int(r.get("line", 0)),
            scan_session=r.get("scan_session"),
            created_at=r.get("created_at"),
        )
        for r in rows
    ]
    return CloudFindingsResponse(findings=findings, total=total, page=page)


# ─── POST /api/scan/all ───────────────────────────────────────────────────────

@cloud_router.post("/scan/all", response_model=ScanAllResponse)
async def scan_all(
    user: CurrentUser,
    code_file: UploadFile | None = File(None, description="Python/JS/etc file for code scan"),
    iac_file: UploadFile | None = File(None, description="Terraform or CloudFormation file"),
    run_iam: bool = Query(True, description="Also run IAM review"),
):
    """
    Run all three scanners in parallel (code + IaC + IAM).
    Any stream that fails is isolated — others still return results.
    45-second overall timeout.
    """
    t0 = time.monotonic()
    session = str(uuid.uuid4())[:8]

    # ── Read uploads ─────────────────────────────────────────────────────────
    code_content: str | None = None
    code_filename = ""
    if code_file:
        raw = await code_file.read()
        code_content = raw.decode("utf-8", errors="replace")
        code_filename = code_file.filename or "upload.py"

    iac_content: str | None = None
    iac_filename = ""
    if iac_file:
        raw = await iac_file.read()
        iac_content = raw.decode("utf-8", errors="replace")
        iac_filename = iac_file.filename or "upload.tf"

    # ── Individual tasks ──────────────────────────────────────────────────────
    # Load org policy once — used by run_code and run_iac for LLM verification
    org_policy = _load_policy(user["id"])

    async def run_code() -> list[CloudFinding]:
        if not code_content:
            return []
        results: list[CloudFinding] = []
        try:
            from butterfence.scanner import scan_code  # type: ignore
            results = list(scan_code(code_content, code_filename))
        except Exception:
            pass
        # LLM policy verification — skipped if no policy uploaded
        if org_policy is not None:
            results = results + _verify_with_llm(code_content, code_filename, user["id"], org_policy)
        return results

    async def run_iac() -> list[CloudFinding]:
        if not iac_content:
            return []
        results: list[CloudFinding] = []
        try:
            from butterfence.iac_scanner import scan_iac_file  # type: ignore
            results = list(scan_iac_file(iac_content, iac_filename))
        except Exception:
            pass
        # LLM policy verification — skipped if no policy uploaded
        if org_policy is not None:
            results = results + _verify_with_llm(iac_content, iac_filename, user["id"], org_policy)
        return results

    async def run_iam_review() -> list[CloudFinding]:
        if not run_iam:
            return []
        try:
            from butterfence.iam_reviewer import review_iam  # type: ignore
            mock = os.environ.get("IAM_MOCK", "0") == "1"
            return await asyncio.get_event_loop().run_in_executor(
                None, review_iam, "us-east-1", mock
            )
        except Exception:
            return []

    try:
        code_res, iac_res, iam_res = await asyncio.wait_for(
            asyncio.gather(run_code(), run_iac(), run_iam_review(), return_exceptions=True),
            timeout=45.0,
        )
    except asyncio.TimeoutError:
        raise HTTPException(status_code=504, detail="Scan timed out after 45 seconds")

    # Unwrap exceptions into empty lists
    def safe(r: list | Exception) -> list:
        return r if isinstance(r, list) else []

    code_findings = safe(code_res)
    iac_findings  = safe(iac_res)
    iam_findings  = safe(iam_res)

    for f_list in (code_findings, iac_findings, iam_findings):
        for f_obj in f_list:
            if hasattr(f_obj, "user_id"):
                f_obj.user_id = user["id"]

    all_findings = code_findings + iac_findings + iam_findings

    # Persist all findings to DB (fire-and-forget)
    if all_findings:
        try:
            insert_cloud_findings(all_findings, scan_session=session)
        except Exception as e:
            logger.warning("Failed to persist scan_all findings: %s", e)

    # Rebuild graph to reflect new findings
    try:
        from butterfence.graph import build_graph  # type: ignore
        build_graph(
            code_content=code_content or "",
            iac_content=iac_content or "",
            user_id=user["id"]
        )
    except Exception as e:
        logger.warning("Failed to rebuild graph after scan_all: %s", e)

    elapsed = int((time.monotonic() - t0) * 1000)

    return ScanAllResponse(
        code=[_finding_to_schema(f, session) for f in code_findings],
        iac=[_finding_to_schema(f, session) for f in iac_findings],
        iam=[_finding_to_schema(f, session) for f in iam_findings],
        total=len(all_findings),
        elapsed_ms=elapsed,
    )


# ─── POST /api/settings/llm-provider ─────────────────────────────────────────

@cloud_router.post("/settings/llm-provider", response_model=LLMProviderResponse)
async def set_llm_provider(
    body: LLMProviderRequest,
    user: CurrentUser,
):
    """Switch the active LLM provider at runtime. Persists in process env."""
    os.environ["LLM_PROVIDER"] = body.provider

    # Reset factory singleton so next ask_llm() picks up the new provider
    try:
        from butterfence.llm.factory import reset_provider
        reset_provider()
    except Exception:
        pass

    return LLMProviderResponse(provider=body.provider, status="ok")


# ─── POST /api/org/config ─────────────────────────────────────────────────────

@cloud_router.post("/org/config", response_model=OrgPolicyResponse)
async def upload_org_config(
    body: OrgPolicyRequest,
    user: CurrentUser,
):
    """Upload an org policy (JSON body). Persists to SQLite or Supabase."""
    from butterfence.org import save_org_policy
    from butterfence.org.schema import OrgPolicy, CustomRule

    # Convert API schema → OrgPolicy domain model
    policy = OrgPolicy(
        org_name=body.org_name,
        language=body.language,
        banned_patterns=body.banned_patterns,
        approved_libraries=body.approved_libraries,
        custom_rules=[
            CustomRule(
                name=r.name,
                files=r.files,
                pattern=r.pattern,
                severity=r.severity,
            )
            for r in body.custom_rules
        ],
        severity_overrides=body.severity_overrides,
        coding_style_notes=body.coding_style_notes,
    )

    ok = save_org_policy(user["id"], policy)

    return OrgPolicyResponse(
        status="ok" if ok else "error",
        org_name=body.org_name,
        rules_loaded=len(body.custom_rules),
        banned_patterns_loaded=len(body.banned_patterns),
    )


# ─── POST /api/graph/build ────────────────────────────────────────────────────

@cloud_router.post("/graph/build")
async def graph_build(
    user: CurrentUser,
    code_file: UploadFile | None = File(None),
    iac_file: UploadFile | None = File(None),
):
    """Build dependency + security graph from uploaded files."""
    try:
        from butterfence.graph import build_graph  # type: ignore
        code_bytes = await code_file.read() if code_file else b""
        iac_bytes  = await iac_file.read()  if iac_file  else b""
        result = build_graph(
            code_content=code_bytes.decode("utf-8", errors="replace"),
            iac_content=iac_bytes.decode("utf-8", errors="replace"),
            user_id=user["id"],
        )
        return result
    except ImportError:
        return {"status": "pending", "message": "Graph module not yet implemented (Phase 9.5)"}
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc


# ─── GET /api/graph/data ──────────────────────────────────────────────────────

@cloud_router.get("/graph/data", response_model=GraphDataResponse)
async def graph_data(user: CurrentUser):
    """Return graph nodes + edges for Cytoscape.js."""
    try:
        from butterfence.graph import get_graph_data  # type: ignore
        return get_graph_data(user_id=user["id"])
    except ImportError:
        return GraphDataResponse(nodes=[], edges=[])
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc


# ─── POST /api/graph/blast-radius ────────────────────────────────────────────

@cloud_router.post("/graph/blast-radius", response_model=BlastRadiusResponse)
async def graph_blast_radius(
    body: dict,
    user: CurrentUser,
):
    """BFS from a vulnerable node — return red/orange/green node lists."""
    node_id = body.get("node_id", "")
    try:
        from butterfence.graph import get_blast_radius  # type: ignore
        return get_blast_radius(node_id=node_id, user_id=user["id"])
    except ImportError:
        return BlastRadiusResponse(node_id=node_id)
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc


# ─── POST /api/graph/simulate ────────────────────────────────────────────────

@cloud_router.post("/graph/simulate", response_model=AttackSimResponse)
async def graph_simulate(
    body: dict,
    user: CurrentUser,
):
    """Simulate attacker path from a vulnerable node — returns BFS path + narrative."""
    node_id = body.get("node_id", "")
    try:
        from butterfence.graph import simulate_attack  # type: ignore
        return simulate_attack(node_id=node_id, user_id=user["id"])
    except ImportError:
        return AttackSimResponse(start_node=node_id, path=[], narrative="Graph module coming in Phase 9.5")
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc


# ─── POST /api/cli/scan (Claude Code integration) ────────────────────────────

@cloud_router.post("/cli/scan", response_model=CliScanResponse)
async def cli_scan(body: CliScanRequest):
    """
    Claude Code integration surface — no Supabase JWT required, uses API key header.
    Accepts a repo path or base64-encoded zip, runs all scanners, returns compact JSON.
    Max 50 findings, detail truncated to 200 chars.
    """
    t0 = time.monotonic()
    findings: list[CloudFinding] = []

    if body.repo_path:
        from pathlib import Path
        p = Path(body.repo_path)
        if not p.exists():
            raise HTTPException(status_code=400, detail=f"Path does not exist: {body.repo_path}")
        try:
            from butterfence.iac_scanner import scan_iac_directory  # type: ignore
            findings.extend(scan_iac_directory(p))
        except ImportError:
            pass
        except Exception:
            pass

    elif body.zip_b64:
        import base64, zipfile, io, tempfile
        try:
            zip_bytes = base64.b64decode(body.zip_b64)
            with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf, tempfile.TemporaryDirectory() as tmp:
                zf.extractall(tmp)
                from pathlib import Path
                tmp_path = Path(tmp)
                from butterfence.iac_scanner import scan_iac_directory  # type: ignore
                findings.extend(scan_iac_directory(tmp_path))
        except ImportError:
            pass
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Could not process zip: {exc}") from exc

    # Cap to 50 findings sorted by severity
    from butterfence.cloud_types import sort_findings
    findings = sort_findings(findings)[:50]

    cli_findings = [
        CliFindingSchema(
            severity=f.severity,
            title=f.title,
            resource=f.resource,
            fix=f.fix,
            file=f.file,
            line=f.line,
            detail=f.detail[:200],
        )
        for f in findings
    ]

    elapsed = int((time.monotonic() - t0) * 1000)
    return CliScanResponse(
        findings=cli_findings,
        total=len(cli_findings),
        critical_count=sum(1 for f in cli_findings if f.severity == "CRITICAL"),
        high_count=sum(1 for f in cli_findings if f.severity == "HIGH"),
        elapsed_ms=elapsed,
    )


# ─── POST /api/code/fix ──────────────────────────────────────────────────────

@cloud_router.post("/code/fix", response_model=CodeFixResponse)
async def code_fix(
    body: CodeFixRequest,
    user: CurrentUser,
):
    """
    Generate an org-policy-aware code fix for the given file and findings.
    Returns a dry-run response — no server-side file modifications.
    Requires Supabase JWT.
    """
    t0 = time.monotonic()

    # 1. Load org policy for this user (optional — graceful if none)
    org_policy = None
    try:
        from butterfence.org import load_org_policy  # type: ignore
        org_policy = load_org_policy(user["id"])
    except Exception:
        pass

    # 2. Build the prompt
    try:
        from butterfence.llm import build_fix_prompt
        prompt = build_fix_prompt(
            file_content=body.file_content,
            file_path=body.file_path,
            findings=[f.model_dump() for f in body.findings],
            org_policy=org_policy,
        )
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Prompt build failed: {exc}") from exc

    # 3. Call LLM
    try:
        from butterfence.llm import ask_llm
        raw = ask_llm(prompt, max_tokens=1024, user_id=user["id"])
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"LLM call failed: {exc}") from exc

    if not raw:
        raise HTTPException(status_code=502, detail="LLM returned an empty response.")

    # 4. Parse JSON response
    import json as _json
    import re as _re
    # Strip markdown code fences if present
    json_str = raw.strip()
    json_match = _re.search(r"```(?:json)?\s*([\s\S]+?)\s*```", json_str)
    if json_match:
        json_str = json_match.group(1)

    try:
        data = _json.loads(json_str)
    except _json.JSONDecodeError:
        # Return raw as rationale so the client can display it
        return CodeFixResponse(
            summary="LLM response could not be parsed as JSON.",
            rationale=raw[:2000],
            edits=[],
            policy_references=[],
        )

    edits = [
        CodeEdit(
            path=e.get("path", body.file_path),
            start_line=int(e.get("start_line", 0)),
            end_line=int(e.get("end_line", 0)),
            replacement=e.get("replacement", ""),
        )
        for e in data.get("edits", [])[:10]  # Phase 7: max 10 edits
    ]

    _ = int((time.monotonic() - t0) * 1000)

    return CodeFixResponse(
        summary=data.get("summary", ""),
        rationale=data.get("rationale", ""),
        edits=edits,
        policy_references=data.get("policy_references", []),
        dry_run=True,
    )


# ─── POST /api/scan/repo ─────────────────────────────────────────────────────

@cloud_router.post("/scan/repo", response_model=RepoScanResponse)
async def scan_repo(
    body: RepoScanRequest,
    user: CurrentUser,
):
    """
    Scan an entire repository (code + IaC + IAM) in parallel.
    repo_path must be accessible on the server filesystem.
    Results are persisted and a security graph is built/updated.
    Requires Supabase JWT.
    """
    from pathlib import Path

    t0 = time.monotonic()
    session = str(uuid.uuid4())[:8]

    if not body.repo_path:
        raise HTTPException(status_code=400, detail="repo_path is required for MVP.")

    repo = Path(body.repo_path)
    if not repo.exists() or not repo.is_dir():
        raise HTTPException(status_code=400, detail=f"Path not found or not a directory: {body.repo_path}")

    # ── Collect files ─────────────────────────────────────────────────────────
    _CODE_EXTS = {".py", ".js", ".ts", ".go", ".java", ".rb", ".php"}
    _IAC_EXTS  = {".tf", ".yaml", ".yml", ".json"}
    _SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}

    code_files: list[Path] = []
    iac_files:  list[Path] = []

    for p in repo.rglob("*"):
        if not p.is_file():
            continue
        if any(part in _SKIP_DIRS for part in p.parts):
            continue
        if p.suffix in _CODE_EXTS and body.include_code:
            code_files.append(p)
        elif p.suffix in _IAC_EXTS and body.include_iac:
            iac_files.append(p)

    # ── Parallel scan tasks ───────────────────────────────────────────────────

    async def run_code_scan() -> list:
        if not body.include_code or not code_files:
            return []
        results = []
        try:
            from butterfence.scanner import scan_code  # type: ignore
            for fp in code_files[:50]:  # cap at 50 files for performance
                try:
                    content = fp.read_text(encoding="utf-8", errors="replace")
                    results.extend(scan_code(content, str(fp.relative_to(repo))))
                except Exception:
                    pass
        except ImportError:
            pass
        return results

    async def run_iac_scan() -> list:
        if not body.include_iac or not iac_files:
            return []
        try:
            from butterfence.iac_scanner import scan_iac_directory  # type: ignore
            return list(scan_iac_directory(repo))
        except ImportError:
            pass
        except Exception:
            pass
        return []

    async def run_iam_scan() -> list:
        if not body.include_iam:
            return []
        try:
            from butterfence.iam_reviewer import review_iam  # type: ignore
            mock = os.environ.get("IAM_MOCK", "0") == "1"
            return await asyncio.get_event_loop().run_in_executor(
                None, review_iam, "us-east-1", mock
            )
        except Exception:
            return []

    try:
        code_res, iac_res, iam_res = await asyncio.wait_for(
            asyncio.gather(run_code_scan(), run_iac_scan(), run_iam_scan(), return_exceptions=True),
            timeout=120.0,
        )
    except asyncio.TimeoutError:
        raise HTTPException(status_code=504, detail="Repo scan timed out after 120 seconds.")

    def _safe(r) -> list:
        return r if isinstance(r, list) else []

    code_findings = _safe(code_res)
    iac_findings  = _safe(iac_res)
    iam_findings  = _safe(iam_res)

    # Tag all findings with user and scan session
    for f_list in (code_findings, iac_findings, iam_findings):
        for f_obj in f_list:
            if hasattr(f_obj, "user_id"):
                f_obj.user_id = user["id"]

    all_findings = code_findings + iac_findings + iam_findings

    # Persist
    if all_findings:
        try:
            insert_cloud_findings(all_findings, scan_session=session)
        except Exception as e:
            logger.warning("scan_repo: failed to persist findings: %s", e)

    # Build / update graph
    try:
        from butterfence.graph import build_graph  # type: ignore
        build_graph(
            code_content="",
            iac_content="",
            user_id=user["id"],
            repo_path=str(repo),
        )
    except Exception:
        pass

    # Build summary
    def _sev(f) -> str:
        return (getattr(f, "severity", "") or "").upper()

    summary = RepoScanSummary(
        critical=sum(1 for f in all_findings if _sev(f) == "CRITICAL"),
        high=sum(1 for f in all_findings if _sev(f) == "HIGH"),
        medium=sum(1 for f in all_findings if _sev(f) == "MEDIUM"),
        low=sum(1 for f in all_findings if _sev(f) == "LOW"),
        code_count=len(code_findings),
        iac_count=len(iac_findings),
        iam_count=len(iam_findings),
        total=len(all_findings),
    )

    elapsed = int((time.monotonic() - t0) * 1000)

    return RepoScanResponse(
        scan_id=session,
        code_findings=[_finding_to_schema(f, session) for f in code_findings],
        iac_findings=[_finding_to_schema(f, session) for f in iac_findings],
        iam_findings=[_finding_to_schema(f, session) for f in iam_findings],
        summary=summary,
        elapsed_ms=elapsed,
    )
