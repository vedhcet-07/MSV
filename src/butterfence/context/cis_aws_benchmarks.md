# CIS AWS Foundations Benchmark — Key Controls Reference
> Source: CIS Amazon Web Services Foundations Benchmark v3.0.0
> Use these controls as ground truth when evaluating IaC and IAM configurations.

---

## 1. IAM — Identity and Access Management

### 1.1 Avoid Root Account Usage
- Root account must not have active access keys.
- MFA must be enabled on the root account.
- Finding title: `Root account has active access keys` → CRITICAL, CVSS 9.0
- Finding title: `Root account MFA not enabled` → CRITICAL, CVSS 9.0

### 1.2 MFA on IAM Users
- All IAM users with console access must have MFA enabled.
- Finding title: `IAM user lacks MFA` → HIGH, CVSS 7.5

### 1.3 No Inline Policies
- Prefer managed policies over inline policies.
- Inline policies bypass centralised policy management.
- Finding title: `Inline IAM policy detected` → MEDIUM, CVSS 5.0

### 1.4 No Wildcard Permissions
- `Action: "*"` or `Resource: "*"` grants excessive privilege.
- Finding title: `Wildcard IAM policy Action:*` → HIGH, CVSS 8.5
- Finding title: `Wildcard IAM policy Resource:*` → HIGH, CVSS 7.5

### 1.5 Credential Rotation
- IAM access keys must be rotated within 90 days.
- IAM passwords must expire within 90 days.
- Finding title: `Access key not rotated in 90+ days` → MEDIUM, CVSS 5.5

### 1.6 No Unused Credentials
- Credentials unused for 45+ days should be disabled.
- Finding title: `Unused IAM credentials detected` → MEDIUM, CVSS 5.0

### 1.7 Privilege Escalation Paths to BLOCK
Combinations that allow privilege escalation (automatically CRITICAL):
- `iam:CreatePolicyVersion` + `iam:SetDefaultPolicyVersion`
- `iam:PassRole` + `ec2:RunInstances` or `lambda:CreateFunction`
- `iam:AttachUserPolicy` or `iam:PutUserPolicy` (self-attach)
- `iam:CreateAccessKey` on other users
- `iam:UpdateAssumeRolePolicy` (role hijacking)
- `iam:AddUserToGroup` (group privilege escalation)
- Finding title: `Privilege escalation path detected` → CRITICAL, CVSS 9.5

### 1.8 Support Role
- A support role must exist for managing AWS Support incidents.

---

## 2. Storage — S3

### 2.1 S3 Block Public Access
- All S3 buckets must have `block_public_acls = true`.
- `block_public_policy = true`, `ignore_public_acls = true`, `restrict_public_buckets = true`.
- Finding title: `S3 bucket has public access enabled` → CRITICAL, CVSS 9.5
- Finding title: `S3 bucket policy allows public access` → CRITICAL, CVSS 9.5

### 2.2 S3 Encryption at Rest
- All S3 buckets must have server-side encryption enabled (SSE-S3 or SSE-KMS).
- Finding title: `S3 bucket not encrypted at rest` → HIGH, CVSS 7.0

### 2.3 S3 Versioning
- Buckets storing sensitive data must have versioning enabled.
- Finding title: `S3 versioning not enabled` → MEDIUM, CVSS 5.0

### 2.4 S3 Logging
- Server access logging must be enabled on all S3 buckets.
- Finding title: `S3 access logging not enabled` → MEDIUM, CVSS 4.5

### 2.5 S3 MFA Delete
- Enable MFA Delete on buckets storing critical data.

---

## 3. Logging — CloudTrail & CloudWatch

### 3.1 CloudTrail Enabled in All Regions
- Multi-region CloudTrail must be enabled.
- Finding title: `CloudTrail not enabled` → CRITICAL, CVSS 9.0

### 3.2 CloudTrail Log Validation
- Log file integrity validation must be enabled.
- Finding title: `CloudTrail log validation disabled` → HIGH, CVSS 7.0

### 3.3 CloudTrail S3 Bucket Not Public
- The S3 bucket storing CloudTrail logs must not be public.
- Finding title: `CloudTrail S3 bucket is public` → CRITICAL, CVSS 9.8

### 3.4 CloudWatch Log Metric Filters
Required metric filters and alarms:
- Unauthorized API calls
- Console sign-in without MFA
- Root account usage
- IAM policy changes
- Route table changes
- VPC changes
- Finding title: `Missing CloudWatch alarm for [event]` → MEDIUM, CVSS 5.0

---

## 4. Networking — VPC & Security Groups

### 4.1 No Unrestricted Inbound on Port 22 (SSH)
- `0.0.0.0/0` or `::/0` inbound on port 22 is a CRITICAL finding.
- Finding title: `Security group allows SSH from 0.0.0.0/0` → CRITICAL, CVSS 9.8

### 4.2 No Unrestricted Inbound on Port 3389 (RDP)
- `0.0.0.0/0` or `::/0` inbound on port 3389 is a CRITICAL finding.
- Finding title: `Security group allows RDP from 0.0.0.0/0` → CRITICAL, CVSS 9.8

### 4.3 No Unrestricted Inbound on Any Port
- Security groups with `0.0.0.0/0` on any port should be reviewed.
- Finding title: `Security group allows unrestricted inbound` → HIGH, CVSS 8.0

### 4.4 Default VPC Security Group
- Default VPC security group must restrict all traffic.
- Finding title: `Default security group allows inbound traffic` → HIGH, CVSS 7.5

### 4.5 VPC Flow Logs
- VPC flow logs must be enabled.
- Finding title: `VPC flow logs disabled` → MEDIUM, CVSS 5.5

### 4.6 No Default VPC
- Default VPCs should be removed from all regions.
- Finding title: `Default VPC in use` → MEDIUM, CVSS 4.5

---

## 5. Encryption — KMS & Secrets

### 5.1 KMS Key Rotation
- KMS CMKs must have automatic key rotation enabled.
- Finding title: `KMS key rotation disabled` → MEDIUM, CVSS 6.0

### 5.2 Hardcoded Secrets
- No AWS credentials in code, IaC, or config files.
- Shannon entropy > 4.5 on strings matching AWS key patterns = HIGH severity.
- Finding title: `Hardcoded AWS access key detected` → CRITICAL, CVSS 10.0
- Finding title: `Hardcoded secret or API key detected` → HIGH, CVSS 8.5

---

## 6. CVSS Score Reference Table

| Severity | CVSS Range | Action |
|----------|-----------|--------|
| CRITICAL | 9.0–10.0  | Block deployment, page on-call |
| HIGH     | 7.0–8.9   | Fix before next release |
| MEDIUM   | 4.0–6.9   | Fix within sprint |
| LOW      | 0.1–3.9   | Fix at discretion |

---

## 7. AI Fix Format
When generating a fix for any finding, use this structure:
```
Fix: <one-line action>
Code: <minimal corrected HCL/JSON/YAML/policy snippet>
Reference: CIS AWS Benchmark [section]
```
