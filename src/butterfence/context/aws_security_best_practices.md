# AWS Security Best Practices — Reference for AI Analysis
> Sources: AWS Well-Architected Security Pillar, AWS IAM Best Practices, AWS re:Inforce guidance.
> Use these rules as ground truth when fixing and explaining cloud security findings.

---

## 1. Terraform IaC — Security Checklist

### 1.1 S3 Bucket
**REQUIRED configuration:**
```hcl
resource "aws_s3_bucket" "example" {
  bucket = "my-secure-bucket"
}

resource "aws_s3_bucket_public_access_block" "example" {
  bucket                  = aws_s3_bucket.example.id
  block_public_acls       = true   # CRITICAL if false
  block_public_policy     = true   # CRITICAL if false
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "example" {
  bucket = aws_s3_bucket.example.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "aws:kms"    # HIGH if missing
    }
  }
}

resource "aws_s3_bucket_versioning" "example" {
  bucket = aws_s3_bucket.example.id
  versioning_configuration { status = "Enabled" }
}
```

### 1.2 Security Groups
**NEVER allow these patterns:**
```hcl
# ❌ CRITICAL — SSH open to the world
ingress {
  from_port   = 22
  to_port     = 22
  protocol    = "tcp"
  cidr_blocks = ["0.0.0.0/0"]
}

# ✅ CORRECT — restrict to bastion or VPN CIDR
ingress {
  from_port   = 22
  to_port     = 22
  protocol    = "tcp"
  cidr_blocks = ["10.0.0.0/8"]   # internal only
}
```

### 1.3 RDS — Database
**REQUIRED:**
```hcl
resource "aws_db_instance" "example" {
  storage_encrypted       = true          # HIGH if false
  publicly_accessible     = false         # CRITICAL if true
  deletion_protection     = true          # MEDIUM if false
  backup_retention_period = 7             # MEDIUM if 0
  multi_az                = true          # MEDIUM if false (production)
  skip_final_snapshot     = false         # HIGH if true in production
}
```

### 1.4 IAM Roles — Least Privilege
```hcl
# ❌ CRITICAL — admin wildcard
resource "aws_iam_policy" "bad" {
  policy = jsonencode({
    Statement = [{
      Effect   = "Allow"
      Action   = "*"           # CRITICAL
      Resource = "*"           # CRITICAL
    }]
  })
}

# ✅ CORRECT — least privilege
resource "aws_iam_policy" "good" {
  policy = jsonencode({
    Statement = [{
      Effect   = "Allow"
      Action   = ["s3:GetObject", "s3:PutObject"]
      Resource = "arn:aws:s3:::my-bucket/*"
    }]
  })
}
```

### 1.5 CloudTrail
```hcl
resource "aws_cloudtrail" "main" {
  name                          = "main"
  s3_bucket_name                = aws_s3_bucket.cloudtrail.id
  include_global_service_events = true   # MEDIUM if false
  is_multi_region_trail         = true   # HIGH if false
  enable_log_file_validation    = true   # HIGH if false
}
```

### 1.6 Lambda
```hcl
resource "aws_lambda_function" "example" {
  # Use a custom role — never use LabRole or admin role
  role = aws_iam_role.lambda_exec.arn

  # Set reserved concurrency to prevent runaway costs
  reserved_concurrent_executions = 10
}

# Lambda functions must not have public URLs without auth
resource "aws_lambda_function_url" "example" {
  authorization_type = "AWS_IAM"   # HIGH if "NONE"
}
```

### 1.7 EKS / ECS
```hcl
resource "aws_eks_cluster" "example" {
  # Endpoint private access is recommended
  vpc_config {
    endpoint_public_access  = false   # MEDIUM if true without IP whitelist
    endpoint_private_access = true
  }
}
```

---

## 2. IAM Policy — Best Practices

### 2.1 Principle of Least Privilege
- Grant only permissions required for the task.
- Never use `"Action": "*"` — always enumerate specific actions.
- Never use `"Resource": "*"` unless action requires it (e.g. `tagging:*`).
- Use `Condition` blocks to restrict by IP, MFA, time, VPC.

### 2.2 Condition Keys (Always Add)
```json
"Condition": {
  "Bool": {
    "aws:MultiFactorAuthPresent": "true",
    "aws:SecureTransport": "true"
  },
  "StringEquals": {
    "aws:RequestedRegion": ["us-east-1", "eu-west-1"]
  }
}
```

### 2.3 Trust Policies — Role Assumption
```json
// ❌ BAD — allows any principal
{
  "Principal": "*"
}

// ✅ GOOD — specific service or account
{
  "Principal": {
    "Service": "lambda.amazonaws.com"
  },
  "Condition": {
    "StringEquals": {
      "aws:SourceAccount": "123456789012"
    }
  }
}
```

### 2.4 Privilege Escalation Chains to Flag
Any role or user with these combinations = CRITICAL:
| Dangerous Combo | Why |
|---|---|
| `iam:CreatePolicyVersion` | Overwrite policy to add `Action:*` |
| `iam:PassRole` + `lambda:CreateFunction` | Run code as another role |
| `iam:AttachUserPolicy` (self) | Self-grant admin |
| `iam:CreateLoginProfile` | Create console access on dormant users |
| `sts:AssumeRole` + wildcard resource | Impersonate any role |
| `iam:PutRolePolicy` | Inject inline policy on any role |

---

## 3. Code Scanning — Secrets & Vulnerabilities

### 3.1 Hardcoded Secrets Patterns (regex triggers)
```
AKIA[0-9A-Z]{16}                    # AWS Access Key ID → CRITICAL
[0-9a-zA-Z/+]{40}                   # AWS Secret Key candidate → CRITICAL (+ Shannon entropy)
ghp_[a-zA-Z0-9]{36}                 # GitHub PAT → CRITICAL
sk-[a-zA-Z0-9]{48}                  # OpenAI key → HIGH
xoxb-[0-9]+-[a-zA-Z0-9]+            # Slack bot token → HIGH
-----BEGIN (RSA|EC) PRIVATE KEY----- # Private key → CRITICAL
password\s*=\s*["'][^"']{8,}["']    # Hardcoded password → HIGH
```

### 3.2 Common Code Vulnerabilities
| Pattern | Severity | Fix |
|---|---|---|
| `eval(user_input)` | CRITICAL | Never eval user input |
| `pickle.loads(untrusted)` | CRITICAL | Use json.loads or msgpack |
| `subprocess.call(shell=True, cmd)` | HIGH | Use array form, no shell=True |
| `os.system(user_input)` | CRITICAL | Use subprocess.run with args list |
| `SQL f-string or %s` (not parameterized) | HIGH | Use parameterized queries |
| `open(user_path)` without path traversal check | HIGH | Use pathlib, validate prefix |
| `hashlib.md5()` or `hashlib.sha1()` for passwords | HIGH | Use bcrypt or argon2 |
| `random.randint()` for tokens/keys | HIGH | Use `secrets.token_hex()` |

### 3.3 Python-Specific
```python
# ❌ CRITICAL — command injection
os.system(f"ls {user_input}")
subprocess.call(user_input, shell=True)

# ✅ CORRECT
subprocess.run(["ls", safe_path], check=True)

# ❌ HIGH — SQL injection
cursor.execute(f"SELECT * FROM users WHERE id={user_id}")

# ✅ CORRECT
cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))
```

---

## 4. CloudFormation — Security Checklist

### 4.1 Required Properties
```yaml
# S3 Bucket
Properties:
  PublicAccessBlockConfiguration:
    BlockPublicAcls: true       # CRITICAL if false
    BlockPublicPolicy: true     # CRITICAL if false
  BucketEncryption:
    ServerSideEncryptionConfiguration:
      - ServerSideEncryptionByDefault:
          SSEAlgorithm: aws:kms  # HIGH if missing

# RDS
Properties:
  StorageEncrypted: true        # HIGH if false
  PubliclyAccessible: false     # CRITICAL if true
  DeletionProtection: true      # MEDIUM if false
```

---

## 5. AI Fix Generation Rules

When generating a fix:
1. **Be specific** — provide the exact HCL/JSON/YAML block to change.
2. **Reference the standard** — cite CIS control number or AWS doc.
3. **One fix per finding** — don't bundle multiple changes.
4. **Include the CVSS score** that the fix resolves.
5. **Severity downgrade** — state what severity the finding becomes after the fix (should be INFO or removed).

### Fix Template
```
Found: [what the scanner detected]
Severity: CRITICAL | HIGH | MEDIUM | LOW (CVSS X.X)
Why: [one sentence explanation]
Fix: [corrected code block]
Reference: CIS AWS Benchmark §X.X | AWS Well-Architected Security Pillar
After fix: Finding resolved (severity drops to INFO)
```

---

## 6. Well-Architected Security Pillar — Summary

| Design Principle | Enforcement |
|---|---|
| Implement a strong identity foundation | IAM roles, not long-lived keys |
| Enable traceability | CloudTrail + VPC flow logs + Config |
| Apply security at all layers | SGs, NACLs, WAF, KMS |
| Automate security best practices | IaC only, no console drift |
| Protect data in transit and at rest | TLS 1.2+, SSE-KMS |
| Keep people away from data | Restrict direct DB/S3 access |
| Prepare for security events | Incident runbooks, GuardDuty |
