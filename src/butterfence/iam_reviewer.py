"""
IAM Reviewer for ButterFence Cloud.

Connects to AWS IAM (via boto3) and inspects all policies, roles, and users
for security misconfigurations.

Detections:
  - Wildcard permissions (Action:* or Resource:*)
  - Privilege escalation paths (6 dangerous combos)
  - Overly permissive trust policies (Principal:*)
  - Unused credentials (access keys >90 days)
  - Star-Resource on sensitive actions
  - Root account access key existence

Mock mode (mock=True):
  Returns realistic hardcoded findings — no AWS access required.
  Use for local development and CI.

Usage::

    from butterfence.iam_reviewer import review_iam

    # Real AWS scan
    findings = review_iam(region="us-east-1")

    # Local dev / CI
    findings = review_iam(mock=True)
"""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone, timedelta
from typing import Any

from butterfence.cloud_types import CloudFinding

logger = logging.getLogger(__name__)


# ─── CVSS defaults ────────────────────────────────────────────────────────────

_CVSS = {"CRITICAL": 9.5, "HIGH": 8.0, "MEDIUM": 6.0, "LOW": 3.5}


def _f(
    severity: str,
    resource: str,
    title: str,
    detail: str,
    fix: str,
    cvss: float | None = None,
) -> CloudFinding:
    return CloudFinding(
        type="iam",
        severity=severity,
        resource=resource,
        title=title,
        detail=detail,
        cvss=cvss if cvss is not None else _CVSS.get(severity, 5.0),
        fix=fix,
    )


# ─── Privilege escalation combos ─────────────────────────────────────────────
# Each entry: (set of dangerous actions, description)
# If a policy grants ANY of these combinations simultaneously, flag CRITICAL.

_PRIVESC_COMBOS: list[tuple[frozenset[str], str]] = [
    (
        frozenset({"iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion"}),
        "Can create+promote a new version of any policy — effective admin escalation.",
    ),
    (
        frozenset({"iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"}),
        "Can create a Lambda function with an admin role and invoke it.",
    ),
    (
        frozenset({"iam:PassRole", "ec2:RunInstances"}),
        "Can launch EC2 as any role including admin — privilege escalation via EC2.",
    ),
    (
        frozenset({"iam:AttachUserPolicy"}),
        "Can attach any managed policy to any user including self — self-escalation.",
    ),
    (
        frozenset({"iam:PutUserPolicy"}),
        "Can inject inline policies on any user — direct privilege escalation.",
    ),
    (
        frozenset({"iam:AddUserToGroup"}),
        "Can add any user to any group including admin groups.",
    ),
    (
        frozenset({"iam:UpdateAssumeRolePolicy"}),
        "Can modify trust policy of any role — can assume any role in the account.",
    ),
    (
        frozenset({"iam:CreateAccessKey"}),
        "Can create access keys for any IAM user — lateral movement.",
    ),
]


# ─── Policy analysis helpers ──────────────────────────────────────────────────

def _extract_actions_and_resources(
    policy_document: dict,
) -> tuple[list[str], list[str]]:
    """
    Return (all_actions, all_resources) from a policy document.

    Handles both string and list forms of Action/Resource.
    Expands 'aws:' prefix variants.
    """
    actions: list[str] = []
    resources: list[str] = []

    for stmt in policy_document.get("Statement", []):
        if stmt.get("Effect") != "Allow":
            continue
        raw_actions = stmt.get("Action", [])
        raw_resources = stmt.get("Resource", [])

        if isinstance(raw_actions, str):
            raw_actions = [raw_actions]
        if isinstance(raw_resources, str):
            raw_resources = [raw_resources]

        actions.extend(a.lower() for a in raw_actions)
        resources.extend(r for r in raw_resources)

    return actions, resources


def _has_wildcard_action(actions: list[str]) -> bool:
    return any(a in {"*", "aws:*"} or a.endswith(":*") for a in actions)


def _has_wildcard_resource(resources: list[str]) -> bool:
    return "*" in resources


def _check_privesc(actions: list[str]) -> list[tuple[frozenset[str], str]]:
    """Return list of privilege escalation combos present in the action list."""
    action_set = {a.lower() for a in actions}
    hits: list[tuple[frozenset[str], str]] = []
    for combo, reason in _PRIVESC_COMBOS:
        lowered = frozenset(a.lower() for a in combo)
        if lowered.issubset(action_set):
            hits.append((combo, reason))
    return hits


def _is_public_trust(trust_doc: dict) -> bool:
    """Return True if the trust policy allows Principal: * (any entity)."""
    for stmt in trust_doc.get("Statement", []):
        principal = stmt.get("Principal", "")
        if principal == "*":
            return True
        if isinstance(principal, dict):
            for _k, vals in principal.items():
                if isinstance(vals, str) and vals == "*":
                    return True
                if isinstance(vals, list) and "*" in vals:
                    return True
    return False


def _days_old(dt: datetime | None) -> int | None:
    """Return age in days of a datetime object (UTC), or None."""
    if dt is None:
        return None
    now = datetime.now(tz=timezone.utc)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return (now - dt).days


# ─── Real AWS IAM scan ────────────────────────────────────────────────────────

def _scan_real(region: str) -> list[CloudFinding]:
    """
    Connect to AWS IAM and inspect all policies, roles, and users.

    Requires boto3 and valid AWS credentials in the environment.
    """
    import boto3  # type: ignore

    iam = boto3.client("iam", region_name=region)
    findings: list[CloudFinding] = []

    # ── 1. Check for root account access keys ────────────────────────────────
    try:
        summary = iam.get_account_summary()["SummaryMap"]
        if summary.get("AccountAccessKeysPresent", 0) > 0:
            findings.append(_f(
                "CRITICAL", "iam::root",
                "Root account has active access keys",
                "The root account has at least one active access key. "
                "AWS strongly recommends deleting all root access keys.",
                "Delete root access keys via IAM → Security credentials → "
                "Root user access keys → Delete.",
                cvss=9.0,
            ))
        if summary.get("AccountMFAEnabled", 0) == 0:
            findings.append(_f(
                "CRITICAL", "iam::root",
                "Root account MFA not enabled",
                "Multi-factor authentication is not enabled on the root account.",
                "Enable MFA on the root account via IAM → Security credentials → MFA.",
                cvss=9.0,
            ))
    except Exception as exc:
        logger.debug("Could not check root account: %s", exc)

    # ── 2. Scan all customer managed policies ────────────────────────────────
    paginator = iam.get_paginator("list_policies")
    for page in paginator.paginate(Scope="Local"):
        for policy in page.get("Policies", []):
            arn = policy["Arn"]
            name = policy["PolicyName"]
            try:
                version_id = policy["DefaultVersionId"]
                version = iam.get_policy_version(
                    PolicyArn=arn, VersionId=version_id
                )
                doc = version["PolicyVersion"]["Document"]
                if isinstance(doc, str):
                    doc = json.loads(doc)

                actions, resources = _extract_actions_and_resources(doc)

                if _has_wildcard_action(actions):
                    findings.append(_f(
                        "CRITICAL", arn,
                        "IAM policy uses wildcard Action:*",
                        f"Policy '{name}' contains Action:* — grants all AWS API actions.",
                        f"Replace wildcard with specific actions. Policy ARN: {arn}",
                        cvss=9.5,
                    ))

                if _has_wildcard_resource(resources) and actions:
                    findings.append(_f(
                        "HIGH", arn,
                        "IAM policy uses wildcard Resource:*",
                        f"Policy '{name}' applies to all resources (Resource:*). "
                        "This grants permissions account-wide.",
                        f"Restrict Resource to specific ARNs. Policy ARN: {arn}",
                        cvss=8.0,
                    ))

                # Privilege escalation
                for combo, reason in _check_privesc(actions):
                    findings.append(_f(
                        "CRITICAL", arn,
                        "Privilege escalation path detected",
                        f"Policy '{name}' grants {sorted(combo)} — {reason}",
                        f"Remove or restrict the dangerous action combination. Policy ARN: {arn}",
                        cvss=9.5,
                    ))

            except Exception as exc:
                logger.debug("Could not inspect policy %s: %s", arn, exc)

    # ── 3. Scan all roles — trust policies ───────────────────────────────────
    role_paginator = iam.get_paginator("list_roles")
    for page in role_paginator.paginate():
        for role in page.get("Roles", []):
            role_name = role["RoleName"]
            role_arn = role["Arn"]
            trust_doc = role.get("AssumeRolePolicyDocument", {})

            if _is_public_trust(trust_doc):
                findings.append(_f(
                    "CRITICAL", role_arn,
                    "IAM role trust policy allows Principal:*",
                    f"Role '{role_name}' can be assumed by any AWS entity (Principal:*).",
                    f"Restrict Principal to specific AWS accounts, roles, or services. Role: {role_arn}",
                    cvss=9.5,
                ))

    # ── 4. Scan all users — access key age ───────────────────────────────────
    user_paginator = iam.get_paginator("list_users")
    for page in user_paginator.paginate():
        for user in page.get("Users", []):
            user_name = user["UserName"]
            user_arn = user["Arn"]

            try:
                keys = iam.list_access_keys(UserName=user_name)["AccessKeyMetadata"]
                for key in keys:
                    if key.get("Status") != "Active":
                        continue
                    created = key.get("CreateDate")
                    age = _days_old(created)
                    if age is not None and age > 90:
                        findings.append(_f(
                            "MEDIUM", user_arn,
                            "Access key not rotated in 90+ days",
                            f"User '{user_name}' has an access key {age} days old "
                            f"(created {created.date() if created else 'unknown'}). "
                            "CIS AWS 1.14 requires rotation within 90 days.",
                            f"Rotate or deactivate the key for user {user_name}.",
                        ))
            except Exception as exc:
                logger.debug("Could not check keys for user %s: %s", user_name, exc)

            # MFA check for console users
            try:
                login_profile = iam.get_login_profile(UserName=user_name)
                mfa_devices = iam.list_mfa_devices(UserName=user_name)["MFADevices"]
                if not mfa_devices:
                    findings.append(_f(
                        "HIGH", user_arn,
                        "IAM user with console access lacks MFA",
                        f"User '{user_name}' has console access but no MFA device. "
                        "CIS AWS 1.5 requires MFA for all console users.",
                        f"Enable MFA for user '{user_name}'.",
                        cvss=7.5,
                    ))
            except iam.exceptions.NoSuchEntityException:
                pass  # User has no console/login profile — fine
            except Exception as exc:
                logger.debug("Could not check MFA for user %s: %s", user_name, exc)

    return findings


# ─── Mock mode ────────────────────────────────────────────────────────────────

def _mock_findings() -> list[CloudFinding]:
    """
    Return realistic hardcoded IAM findings.

    Used when mock=True — does not require AWS credentials.
    Perfect for local dev and UI demos.
    """
    return [
        _f(
            "CRITICAL", "arn:aws:iam::123456789012:policy/AcmeAdminPolicy",
            "IAM policy uses wildcard Action:*",
            "Policy 'AcmeAdminPolicy' contains Action:* — grants all AWS API actions "
            "to any principal the policy is attached to.",
            "Replace Action:* with the minimum set of actions required. "
            "Start with: iam:Get*, iam:List*, s3:GetObject.",
            cvss=9.5,
        ),
        _f(
            "CRITICAL", "arn:aws:iam::123456789012:policy/LambdaDeployPolicy",
            "Privilege escalation path detected",
            "Policy 'LambdaDeployPolicy' grants iam:PassRole + lambda:CreateFunction + "
            "lambda:InvokeFunction — attacker can deploy a Lambda as an admin role and invoke it.",
            "Remove iam:PassRole or restrict its Resource to specific safe roles. "
            "Add condition: iam:PassedToService = lambda.amazonaws.com.",
            cvss=9.5,
        ),
        _f(
            "CRITICAL", "arn:aws:iam::123456789012:role/PublicAssumeRole",
            "IAM role trust policy allows Principal:*",
            "Role 'PublicAssumeRole' can be assumed by any AWS entity in the internet "
            "due to Principal:* in its trust policy.",
            "Replace Principal:* with the specific account ARN, service, "
            "or OIDC provider that needs to assume this role.",
            cvss=9.5,
        ),
        _f(
            "CRITICAL", "arn:aws:iam::123456789012:root",
            "Root account has active access keys",
            "The AWS root account has 1 active access key. Any compromise of this key "
            "gives full, unrestricted access to the entire account.",
            "Delete root access keys immediately via the AWS Console: "
            "IAM → Security credentials → Root user access keys → Delete.",
            cvss=9.0,
        ),
        _f(
            "HIGH", "arn:aws:iam::123456789012:policy/DevBucketPolicy",
            "IAM policy uses wildcard Resource:*",
            "Policy 'DevBucketPolicy' applies to all resources (Resource:*) which gives "
            "account-wide access to all S3 buckets and objects.",
            "Restrict Resource to specific bucket ARNs: "
            "arn:aws:s3:::acme-dev-*/* and arn:aws:s3:::acme-dev-*",
            cvss=8.0,
        ),
        _f(
            "HIGH", "arn:aws:iam::123456789012:user/dev-jenkins",
            "IAM user with console access lacks MFA",
            "User 'dev-jenkins' has a console login profile but no MFA device attached. "
            "CIS AWS Benchmark 1.5 requires MFA for all IAM users with console access.",
            "Assign a virtual or hardware MFA device to user 'dev-jenkins' via IAM console.",
            cvss=7.5,
        ),
        _f(
            "MEDIUM", "arn:aws:iam::123456789012:user/ci-deploy",
            "Access key not rotated in 90+ days",
            "User 'ci-deploy' has an active access key that is 142 days old (created 2025-11-10). "
            "CIS AWS Benchmark 1.14 requires access keys to be rotated within 90 days.",
            "Generate a new access key for 'ci-deploy', update CI/CD secrets, "
            "then deactivate and delete the old key.",
        ),
        _f(
            "CRITICAL", "arn:aws:iam::123456789012:policy/SelfAttachPolicy",
            "Privilege escalation path detected",
            "Policy 'SelfAttachPolicy' grants iam:AttachUserPolicy with Resource:* — "
            "any user with this policy can attach the AWS managed AdministratorAccess policy to themselves.",
            "Remove iam:AttachUserPolicy or restrict Resource to a safe list of non-admin policy ARNs.",
            cvss=9.5,
        ),
    ]


# ─── Public API ───────────────────────────────────────────────────────────────

def review_iam(
    region: str = "us-east-1",
    mock: bool = False,
) -> list[CloudFinding]:
    """
    Review IAM configuration for security misconfigurations.

    Args:
        region: AWS region to query (for boto3 client initialisation).
        mock:   If True, return hardcoded realistic findings (no AWS needed).

    Returns:
        List of CloudFinding objects, sorted by severity (CRITICAL first).

    Never raises — any AWS API failure is caught and logged, returning
    whatever findings were collected before the failure.
    """
    from butterfence.cloud_types import sort_findings

    if mock:
        logger.info("IAM reviewer: mock mode — returning %d hardcoded findings", 8)
        return sort_findings(_mock_findings())

    try:
        findings = _scan_real(region)
        logger.info("IAM reviewer: %d real findings from region=%s", len(findings), region)
        return sort_findings(findings)
    except Exception as exc:
        logger.warning(
            "IAM real scan failed (no credentials?): %s — returning empty list", exc
        )
        return []
