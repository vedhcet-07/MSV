# ButterFence Demo — Intentionally Vulnerable Terraform
# Run: POST /api/iac/scan with this file to see ButterFence findings.
# DO NOT apply this to real infrastructure.

provider "aws" {
  region = "us-east-1"
}

# ───────────────────────────────────────────────────────────────────────────────
# FINDING 1 (CRITICAL): S3 bucket with public ACL
# FINDING 2 (CRITICAL): block_public_acls = false
# ───────────────────────────────────────────────────────────────────────────────
resource "aws_s3_bucket" "demo" {
  bucket = "acme-demo-data"
  acl    = "public-read"              # CRITICAL: public S3 bucket
}

resource "aws_s3_bucket_public_access_block" "demo" {
  bucket                  = aws_s3_bucket.demo.id
  block_public_acls       = false     # CRITICAL: public access not blocked
  block_public_policy     = false     # CRITICAL: block_public_policy=false
  ignore_public_acls      = true
  restrict_public_buckets = false     # CRITICAL: restrict_public_buckets=false
}

# ───────────────────────────────────────────────────────────────────────────────
# FINDING 3 (CRITICAL): Security group allows SSH from 0.0.0.0/0
# FINDING 4 (CRITICAL): Security group allows RDP from 0.0.0.0/0
# ───────────────────────────────────────────────────────────────────────────────
resource "aws_security_group" "web" {
  name = "web-sg"

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]      # CRITICAL: SSH open to world
  }

  ingress {
    from_port   = 3389
    to_port     = 3389
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]      # CRITICAL: RDP open to world
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

# ───────────────────────────────────────────────────────────────────────────────
# FINDING 5 (CRITICAL): IAM policy with wildcard Action
# FINDING 6 (HIGH): IAM policy with wildcard Resource
# ───────────────────────────────────────────────────────────────────────────────
resource "aws_iam_policy" "admin" {
  name = "acme-admin"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "*"            # CRITICAL: wildcard action
      "Resource" : "*"         # HIGH: wildcard resource
    }]
  })
}

# ───────────────────────────────────────────────────────────────────────────────
# FINDING 7 (CRITICAL): RDS is publicly accessible
# FINDING 8 (HIGH): RDS storage not encrypted
# FINDING 9 (MEDIUM): RDS no deletion protection
# FINDING 10 (HIGH): RDS skip final snapshot
# FINDING 11 (MEDIUM): RDS no backup
# ───────────────────────────────────────────────────────────────────────────────
resource "aws_db_instance" "main" {
  engine                  = "mysql"
  instance_class          = "db.t3.micro"
  allocated_storage       = 20
  username                = "admin"
  password                = "password123"     # Would be caught by secret scan
  publicly_accessible     = true              # CRITICAL
  storage_encrypted       = false             # HIGH
  deletion_protection     = false             # MEDIUM
  skip_final_snapshot     = true              # HIGH
  backup_retention_period = 0                 # MEDIUM
}

# ───────────────────────────────────────────────────────────────────────────────
# FINDING 12 (MEDIUM): KMS key rotation disabled
# ───────────────────────────────────────────────────────────────────────────────
resource "aws_kms_key" "main" {
  description             = "Main encryption key"
  enable_key_rotation     = false             # MEDIUM
}

# ───────────────────────────────────────────────────────────────────────────────
# FINDING 13 (HIGH): CloudTrail log validation disabled
# FINDING 14 (MEDIUM): CloudTrail not multi-region
# ───────────────────────────────────────────────────────────────────────────────
resource "aws_cloudtrail" "main" {
  name                          = "acme-trail"
  s3_bucket_name                = aws_s3_bucket.demo.id
  enable_log_file_validation    = false       # HIGH
  is_multi_region_trail         = false       # MEDIUM
}

# ───────────────────────────────────────────────────────────────────────────────
# FINDING 15 (HIGH): Lambda URL with no authorization
# ───────────────────────────────────────────────────────────────────────────────
resource "aws_lambda_function_url" "api" {
  function_name      = "acme-api"
  authorization_type = "NONE"                # HIGH: public Lambda URL
}
