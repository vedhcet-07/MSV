"""
Pydantic schema for org-specific security policy.

Used by config.py to validate YAML/JSON policy files before
persisting or injecting into LLM prompts.
"""

from __future__ import annotations

from typing import Any
from pydantic import BaseModel, Field, field_validator


class CustomRule(BaseModel):
    """A single org-defined detection rule."""
    name: str = Field(..., description="Rule identifier (kebab-case)")
    files: str = Field(default="**/*", description="Glob pattern for files to apply this rule to")
    pattern: str = Field(..., description="Regex pattern to detect")
    severity: str = Field(default="HIGH", description="CRITICAL | HIGH | MEDIUM | LOW")
    message: str = Field(default="", description="Human-readable description of the violation")

    @field_validator("severity")
    @classmethod
    def validate_severity(cls, v: str) -> str:
        valid = {"CRITICAL", "HIGH", "MEDIUM", "LOW"}
        v = v.upper()
        if v not in valid:
            raise ValueError(f"severity must be one of {valid}")
        return v


class OrgPolicy(BaseModel):
    """
    Validated org-specific security policy.

    Fields mirror the YAML format in demo/org-policy.yaml.
    """
    org_name: str = Field(default="", description="Organisation name (used in LLM prompt context)")
    language: str = Field(default="", description="Primary language e.g. python, javascript")

    # Code / IaC patterns to always flag
    banned_patterns: list[str] = Field(
        default_factory=list,
        description="Regex patterns that must never appear in code or IaC",
    )

    # Packages that are allowed (scanner skips them)
    approved_libraries: list[str] = Field(
        default_factory=list,
        description="Package names to whitelist from supply-chain scanner",
    )

    # Custom rule definitions
    custom_rules: list[CustomRule] = Field(
        default_factory=list,
        description="Org-specific detection rules with names, patterns, severities",
    )

    # Override default severity for specific CIS control IDs
    severity_overrides: dict[str, str] = Field(
        default_factory=dict,
        description="Map of finding title prefix → new severity, e.g. {'S3 bucket': 'CRITICAL'}",
    )

    # Free-text style guide injected verbatim into LLM prompt
    coding_style_notes: str = Field(
        default="",
        description="Freeform style guidance injected into every AI analysis prompt",
    )

    def to_dict(self) -> dict[str, Any]:
        return self.model_dump()

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "OrgPolicy":
        return cls(**data)
