FROM python:3.11-slim

LABEL org.opencontainers.image.title="ButterFence Cloud Security Scanner"
LABEL org.opencontainers.image.description="Scan code, IaC, and IAM policies for security vulnerabilities"
LABEL org.opencontainers.image.licenses="MIT"

# Install the butterfence-cloud package
RUN pip install --no-cache-dir "butterfence-cloud==0.1.0"

# Copy and set up the entrypoint
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

ENTRYPOINT ["/entrypoint.sh"]
