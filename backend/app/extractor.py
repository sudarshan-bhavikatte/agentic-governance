from __future__ import annotations

import io
import json
import os
import re
from dataclasses import dataclass
from typing import Any, Protocol

import httpx
from pypdf import PdfReader

from app.models import PolicyTestCreate

EXTRACTION_SYSTEM_PROMPT = """You convert plain-English agent governance policies into deterministic Cedar policies and unit test cases.

Return STRICT JSON only (no prose, no markdown outside JSON) matching this exact schema:
{
  "name": "Short descriptive policy name",
  "cedar_text": "Valid static Cedar permit/forbid policy statements",
  "tests": [
    {
      "description": "What this test checks",
      "principal": "Agent::\\"support-bot\\"",
      "action": "Action::\\"process_refund\\"",
      "resource": "Tool::\\"orders/process_refund\\"",
      "context": {"amount": 100.0},
      "expected_verdict": "ALLOW"
    }
  ]
}

Rules:
- Use ONLY entity types Agent (principal), Action (action), and Tool (resource).
- Use static permit/forbid statements only (no templates).
- For decimal/float amounts in Cedar conditions, use Cedar decimal methods, e.g. `context.amount.lessThanOrEqual(decimal("500.00"))`.
- Include both ALLOW and DENY test cases covering boundary and forbidden conditions.
"""

_FENCE_RE = re.compile(r"^\s*```(?:json)?\s*(.*?)\s*```\s*$", re.DOTALL)


@dataclass(frozen=True)
class ExtractionResult:
    name: str
    cedar_text: str
    tests: list[PolicyTestCreate]


class ExtractorClient(Protocol):
    def extract(self, document_text: str, policy_name: str | None = None) -> ExtractionResult:
        ...


def parse_extraction_json(raw_text: str, fallback_name: str | None = None) -> ExtractionResult:
    """Parse and validate LLM JSON output into an ExtractionResult."""
    cleaned = raw_text.strip()
    fence_match = _FENCE_RE.match(cleaned)
    if fence_match:
        cleaned = fence_match.group(1).strip()

    try:
        data: Any = json.loads(cleaned)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Extractor returned invalid JSON: {exc}") from exc

    if not isinstance(data, dict):
        raise ValueError("Extractor output must be a JSON object.")

    raw_name = fallback_name or data.get("name")
    if not isinstance(raw_name, str) or not raw_name.strip():
        raise ValueError("Extractor output missing non-empty 'name'.")

    cedar_text = data.get("cedar_text")
    if not isinstance(cedar_text, str) or not cedar_text.strip():
        raise ValueError("Extractor output missing non-empty 'cedar_text'.")

    raw_tests = data.get("tests")
    if not isinstance(raw_tests, list) or len(raw_tests) == 0:
        raise ValueError("Extractor output must include a non-empty 'tests' list.")

    tests: list[PolicyTestCreate] = []
    for idx, item in enumerate(raw_tests):
        if not isinstance(item, dict):
            raise ValueError(f"Extractor test at index {idx} must be a JSON object.")
        try:
            tests.append(PolicyTestCreate.model_validate(item))
        except Exception as exc:
            raise ValueError(f"Invalid extractor test at index {idx}: {exc}") from exc

    return ExtractionResult(
        name=raw_name.strip()[:200],
        cedar_text=cedar_text.strip(),
        tests=tests,
    )


def extract_text_from_pdf(pdf_bytes: bytes) -> str:
    """Extract plain text from a PDF document."""
    try:
        reader = PdfReader(io.BytesIO(pdf_bytes))
        pages = [page.extract_text() or "" for page in reader.pages]
    except Exception as exc:
        raise ValueError(f"Failed to parse PDF document: {exc}") from exc

    text = "\n\n".join(p.strip() for p in pages if p.strip()).strip()
    if not text:
        raise ValueError("PDF document contains no extractable text.")
    return text


class OpenRouterExtractorClient:
    """Thin OpenRouter (OpenAI-compatible) LLM client for policy extraction."""

    def __init__(
        self,
        *,
        api_key: str,
        model: str = "openai/gpt-4o-mini",
        base_url: str = "https://openrouter.ai/api/v1",
        timeout_s: float = 30.0,
    ) -> None:
        self.api_key = api_key
        self.model = model
        self.base_url = base_url.rstrip("/")
        self.timeout_s = timeout_s

    def extract(self, document_text: str, policy_name: str | None = None) -> ExtractionResult:
        user_prompt = document_text.strip()
        if policy_name:
            user_prompt = f"Policy name: {policy_name}\n\n{user_prompt}"

        response = httpx.post(
            f"{self.base_url}/chat/completions",
            headers={
                "Authorization": f"Bearer {self.api_key}",
                "Content-Type": "application/json",
            },
            json={
                "model": self.model,
                "temperature": 0,
                "response_format": {"type": "json_object"},
                "messages": [
                    {"role": "system", "content": EXTRACTION_SYSTEM_PROMPT},
                    {"role": "user", "content": user_prompt},
                ],
            },
            timeout=self.timeout_s,
        )
        response.raise_for_status()
        payload = response.json()
        try:
            content = payload["choices"][0]["message"]["content"]
        except (KeyError, IndexError, TypeError) as exc:
            raise ValueError("Unexpected OpenRouter response format.") from exc
        if not isinstance(content, str):
            raise ValueError("OpenRouter response content must be a string.")
        return parse_extraction_json(content, fallback_name=policy_name)


def default_extractor_from_env() -> ExtractorClient | None:
    api_key = os.environ.get("OPENROUTER_API_KEY", "").strip()
    if not api_key:
        return None
    model = os.environ.get("OPENROUTER_MODEL", "openai/gpt-4o-mini").strip() or "openai/gpt-4o-mini"
    base_url = os.environ.get("OPENROUTER_BASE_URL", "https://openrouter.ai/api/v1").strip()
    return OpenRouterExtractorClient(api_key=api_key, model=model, base_url=base_url)

