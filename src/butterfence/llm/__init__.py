"""
Public entrypoint for the ButterFence LLM module.

Usage::

    from butterfence.llm import ask_llm

    answer = ask_llm("Analyse this IaC snippet for security issues: ...")

The function:
1. Resolves the provider via factory.get_llm() (respects LLM_PROVIDER env var).
2. Optionally prepends RAG context from src/butterfence/context/*.md files.
3. Optionally prepends org-specific policy text (Phase 6.5).
4. Returns the provider's text response.

If the provider raises for any reason the function returns "" so callers
don't need individual try/except blocks.
"""

from __future__ import annotations

import logging
import os
from functools import lru_cache
from pathlib import Path

from butterfence.llm.base import BaseLLMProvider
from butterfence.llm.factory import get_llm, reset_provider

__all__ = ["ask_llm", "build_fix_prompt", "build_verify_prompt", "get_llm", "reset_provider", "BaseLLMProvider"]

logger = logging.getLogger(__name__)

# Directory where CIS/AWS context .md files live (Phase 6)
_CONTEXT_DIR = Path(__file__).parent.parent / "context"


@lru_cache(maxsize=1)
def _load_static_context() -> str:
    """
    Load all .md files from src/butterfence/context/ and join them.
    Cached after first load — files don't change at runtime.
    Returns "" if the directory doesn't exist yet (Phase 6 will create it).
    """
    if not _CONTEXT_DIR.exists():
        return ""
    parts: list[str] = []
    for md_file in sorted(_CONTEXT_DIR.glob("*.md")):
        try:
            text = md_file.read_text(encoding="utf-8").strip()
            if text:
                parts.append(f"# {md_file.stem}\n{text}")
        except Exception as exc:
            logger.debug("Could not read context file %s: %s", md_file, exc)
    return "\n\n".join(parts)


def _load_org_context(user_id: str | None) -> str:
    """
    Load org-specific policy context for a user (Phase 6.5).
    Returns "" until Phase 6.5 wires the Supabase org_policies table.
    """
    if not user_id:
        return ""
    try:
        from butterfence.org import load_org_policy, format_policy_context  # type: ignore
        policy = load_org_policy(user_id)
        return format_policy_context(policy) if policy else ""
    except ImportError:
        return ""  # org module not yet built
    except Exception as exc:
        logger.debug("Could not load org context for user %s: %s", user_id, exc)
        return ""


def ask_llm(
    prompt: str,
    *,
    max_tokens: int = 512,
    include_context: bool = True,
    user_id: str | None = None,
) -> str:
    """
    Ask the active LLM provider a question and return its text response.

    Args:
        prompt:          The security analysis / question prompt.
        max_tokens:      Maximum tokens in the response. Default 512.
        include_context: If True, prepend CIS/AWS RAG context. Default True.
        user_id:         Supabase user ID for org-policy context injection.

    Returns:
        The model's response string, or "" on failure.

    The full prompt sent to the model is::

        [RAG context block]     ← CIS benchmarks + AWS best practices (.md files)
        [Org policy block]      ← user-specific banned patterns / overrides
        [your prompt]
    """
    parts: list[str] = []

    if include_context:
        rag = _load_static_context()
        if rag:
            parts.append(
                "=== AWS & CIS Security Context (use as ground truth) ===\n"
                + rag
            )

    org_ctx = _load_org_context(user_id)
    if org_ctx:
        parts.append(
            "=== Org-Specific Policy (apply these rules first) ===\n"
            + org_ctx
        )

    parts.append(prompt)
    full_prompt = "\n\n".join(parts)

    provider = get_llm()
    logger.debug("ask_llm via %r, prompt_len=%d", provider, len(full_prompt))

    try:
        return provider.ask(full_prompt, max_tokens=max_tokens)
    except Exception as exc:
        logger.error("ask_llm failed (%r): %s", provider, exc)
        return ""


def build_fix_prompt(
    file_content: str,
    file_path: str,
    findings: list,
    org_policy=None,
) -> str:
    """
    Build a structured LLM prompt for generating a policy-aware code fix.

    Args:
        file_content:  Full source file content (truncated to 3000 lines max).
        file_path:     Path/filename of the file (used to infer language/purpose).
        findings:      List of CloudFinding objects or dicts with rule_id, message,
                       severity, start_line, end_line fields.
        org_policy:    Optional OrgPolicy object. If provided, its rules are injected
                       into the prompt so the LLM avoids policy violations.

    Returns:
        A structured prompt string ready to pass to ask_llm(..., max_tokens=1024).
        The model is instructed to return a JSON object with:
            {
              "summary": "...",
              "rationale": "...",
              "edits": [
                {"path": "...", "start_line": N, "end_line": N, "replacement": "..."}
              ],
              "policy_references": ["org:banned_patterns.eval", "cis:s3.public_access"]
            }
    """
    # ── Phase 7 guard: truncate oversized files ───────────────────────────────
    MAX_LINES = 3000
    lines = file_content.splitlines()
    if len(lines) > MAX_LINES:
        file_content = "\n".join(lines[:MAX_LINES])
        file_content += f"\n\n# [TRUNCATED — file exceeds {MAX_LINES} lines. Only first {MAX_LINES} lines shown.]"
        logger.warning(
            "build_fix_prompt: file %s truncated to %d lines (was %d)",
            file_path, MAX_LINES, len(lines),
        )

    parts: list[str] = []

    # ── File context ──────────────────────────────────────────────────────────
    parts.append(
        f"You are a senior security engineer. You must fix the security issues listed below "
        f"in the file `{file_path}`.\n\n"
        f"If the file's purpose is not obvious from its name, infer it from its content.\n\n"
        f"**File: `{file_path}`**\n```\n{file_content}\n```"
    )

    # ── Findings ──────────────────────────────────────────────────────────────
    if findings:
        finding_lines = ["**Security findings to fix:**"]
        for i, f in enumerate(findings[:10], 1):  # max 10 findings per Phase 7
            if hasattr(f, "title"):
                # CloudFinding object
                rule_id   = getattr(f, "type", "unknown")
                message   = f.title
                severity  = getattr(f, "severity", "HIGH")
                start_line = getattr(f, "line", 0)
                end_line   = getattr(f, "line", 0)
                detail     = getattr(f, "detail", "")
            elif isinstance(f, dict):
                rule_id    = f.get("rule_id", f.get("type", "unknown"))
                message    = f.get("message", f.get("title", ""))
                severity   = f.get("severity", "HIGH")
                start_line = f.get("start_line", f.get("line", 0))
                end_line   = f.get("end_line", f.get("line", 0))
                detail     = f.get("detail", "")
            else:
                continue

            loc = f"line {start_line}" if start_line == end_line else f"lines {start_line}–{end_line}"
            finding_lines.append(
                f"{i}. [{severity}] Rule `{rule_id}` at {loc}: {message}"
                + (f"\n   Detail: {detail}" if detail else "")
            )
        parts.append("\n".join(finding_lines))

    # ── Org policy ────────────────────────────────────────────────────────────
    if org_policy is not None:
        policy_parts = ["**Org Policy (apply these rules first — do NOT violate them):**"]

        banned = getattr(org_policy, "banned_patterns", []) or []
        if banned:
            policy_parts.append("Banned patterns (must not appear in output code):")
            policy_parts.extend(f"  - `{p}`" for p in banned)

        approved = getattr(org_policy, "approved_libraries", []) or []
        if approved:
            policy_parts.append(f"Approved libraries: {', '.join(approved)}")

        custom_rules = getattr(org_policy, "custom_rules", []) or []
        if custom_rules:
            policy_parts.append("Custom rules:")
            for r in custom_rules:
                name     = getattr(r, "name", r.get("name", "")) if isinstance(r, dict) else getattr(r, "name", "")
                pattern  = getattr(r, "pattern", r.get("pattern", "")) if isinstance(r, dict) else getattr(r, "pattern", "")
                severity = getattr(r, "severity", r.get("severity", "HIGH")) if isinstance(r, dict) else getattr(r, "severity", "HIGH")
                policy_parts.append(f"  - [{severity}] `{name}`: pattern `{pattern}`")

        overrides = getattr(org_policy, "severity_overrides", {}) or {}
        if overrides:
            policy_parts.append("Severity overrides: " + ", ".join(f"{k}→{v}" for k, v in overrides.items()))

        notes = getattr(org_policy, "coding_style_notes", "") or ""
        if notes:
            policy_parts.append(f"Coding style notes:\n{notes}")

        parts.append("\n".join(policy_parts))

    # ── Output instructions ───────────────────────────────────────────────────
    parts.append(
        "**Instructions:**\n"
        "1. Fix ALL findings listed above without introducing new vulnerabilities.\n"
        "2. Strictly respect every org policy rule — mention each one you apply.\n"
        "3. Do NOT modify lines unrelated to the findings.\n"
        "4. Return ONLY valid JSON (no markdown, no explanation outside the JSON).\n"
        "5. Maximum 10 edits per response.\n\n"
        "**Required JSON format:**\n"
        "```json\n"
        "{\n"
        '  "summary": "One sentence describing what was fixed.",\n'
        '  "rationale": "Why each change is safe and correct.",\n'
        '  "edits": [\n'
        '    {\n'
        '      "path": "same as the file path above",\n'
        '      "start_line": 41,\n'
        '      "end_line": 48,\n'
        '      "replacement": "corrected code block here"\n'
        '    }\n'
        '  ],\n'
        '  "policy_references": ["org:banned_patterns.eval", "cis:s3.public_access"]\n'
        "}\n"
        "```"
    )

    return "\n\n".join(parts)


def build_verify_prompt(
    file_content: str,
    file_path: str,
    org_policy,
) -> str:
    """
    Build an LLM prompt to verify a file against the org policy and return
    a JSON array of security findings.

    The model is instructed to return ONLY a JSON array of objects:
        [
          {
            "title": "...",
            "severity": "HIGH",
            "line": 12,
            "detail": "...",
            "fix": "..."
          },
          ...
        ]

    Returns "" if org_policy is None (so callers can skip safely).
    """
    if org_policy is None:
        return ""

    # Truncate very large files to avoid token overflow
    MAX_LINES = 2000
    lines = file_content.splitlines()
    truncated = False
    if len(lines) > MAX_LINES:
        file_content = "\n".join(lines[:MAX_LINES])
        truncated = True

    # Build a concise policy summary for the prompt
    policy_summary_parts: list[str] = []

    banned = getattr(org_policy, "banned_patterns", []) or []
    if banned:
        policy_summary_parts.append(
            "Banned patterns (regex — flag any match as HIGH or above):\n"
            + "\n".join(f"  - {p}" for p in banned)
        )

    custom_rules = getattr(org_policy, "custom_rules", []) or []
    if custom_rules:
        rule_lines = ["Custom rules:"]
        for r in custom_rules:
            if isinstance(r, dict):
                name    = r.get("name", "")
                pattern = r.get("pattern", "")
                sev     = r.get("severity", "HIGH")
                msg     = r.get("message", "")
            else:
                name    = getattr(r, "name", "")
                pattern = getattr(r, "pattern", "")
                sev     = getattr(r, "severity", "HIGH")
                msg     = getattr(r, "message", "")
            rule_lines.append(f"  [{sev}] {name}: pattern={pattern!r}" + (f" — {msg}" if msg else ""))
        policy_summary_parts.append("\n".join(rule_lines))

    approved = getattr(org_policy, "approved_libraries", []) or []
    if approved:
        policy_summary_parts.append(
            "Approved libraries (do NOT flag supply-chain issues for these): "
            + ", ".join(approved)
        )

    overrides = getattr(org_policy, "severity_overrides", {}) or {}
    if overrides:
        policy_summary_parts.append(
            "Severity overrides: "
            + ", ".join(f"{k} → {v}" for k, v in overrides.items())
        )

    notes = getattr(org_policy, "coding_style_notes", "") or ""
    if notes:
        policy_summary_parts.append(f"Coding style requirements:\n{notes.strip()}")

    if not policy_summary_parts:
        return ""  # empty policy with no actual rules — nothing to check

    policy_block = "\n\n".join(policy_summary_parts)
    trunc_note = f"\n\n[NOTE: File truncated to {MAX_LINES} lines]" if truncated else ""

    return (
        f"You are a security auditor. Your task is to check whether the following file "
        f"violates ANY of the org policy rules listed below.\n\n"
        f"**File: `{file_path}`**\n"
        f"```\n{file_content}{trunc_note}\n```\n\n"
        f"**Org Policy:**\n{policy_block}\n\n"
        f"**Instructions:**\n"
        f"1. Read the file carefully and identify EVERY violation of the org policy.\n"
        f"2. If no violations are found, return an empty JSON array: []\n"
        f"3. Return ONLY a valid JSON array — no markdown, no extra text.\n"
        f"4. Each item must have exactly these fields: "
        f"title, severity (CRITICAL/HIGH/MEDIUM/LOW), line (integer, 0 if unknown), "
        f"detail, fix.\n\n"
        f"**Response format:**\n"
        f'[\n  {{"title": "...", "severity": "HIGH", "line": 12, '
        f'"detail": "...", "fix": "..."}}\n]'
    )

