"""
AWS Bedrock provider — PRIMARY for ButterFence Cloud.

Uses boto3 `converse` API (unified across all Bedrock models).
Default model: us.anthropic.claude-3-5-sonnet-20241022-v2:0

Required env vars:
  AWS_REGION            (or AWS_DEFAULT_REGION) — default us-east-1
  AWS_ACCESS_KEY_ID     (or IAM role / instance profile)
  AWS_SECRET_ACCESS_KEY
"""

from __future__ import annotations

import os
import logging

from butterfence.llm.base import BaseLLMProvider

logger = logging.getLogger(__name__)

_DEFAULT_MODEL = "us.meta.llama3-3-70b-instruct-v1:0"

class BedrockProvider(BaseLLMProvider):
    def __init__(
        self,
        model_id: str | None = None,
        region: str | None = None,
    ) -> None:
        self.model_id = model_id or os.environ.get("BEDROCK_MODEL_ID", _DEFAULT_MODEL)
        self.region = region or os.environ.get("AWS_REGION") or os.environ.get("AWS_DEFAULT_REGION", "us-east-1")
        self._client = None  # lazy init

    def _get_client(self):
        if self._client is None:
            try:
                import boto3  # type: ignore
                self._client = boto3.client("bedrock-runtime", region_name=self.region)
            except ImportError as e:
                raise RuntimeError("boto3 is required for BedrockProvider. pip install boto3") from e
        return self._client

    def ask(self, prompt: str, max_tokens: int = 512) -> str:
        try:
            client = self._get_client()
            resp = client.converse(
                modelId=self.model_id,
                messages=[
                    {
                        "role": "user",
                        "content": [{"text": prompt}],
                    }
                ],
                inferenceConfig={
                    "maxTokens": max_tokens,
                    "temperature": 0.1,   # low temp for security analysis
                    "topP": 0.9,
                },
            )
            output = resp["output"]["message"]["content"]
            return "".join(block.get("text", "") for block in output).strip()
        except Exception as exc:
            logger.warning("BedrockProvider.ask failed: %s", exc)
            return ""
