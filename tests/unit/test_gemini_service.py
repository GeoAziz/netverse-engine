import asyncio
import sys
import types

import pytest

from core.config import settings
from services import gemini


def test_gemini_uses_stateless_non_tool_interaction(monkeypatch):
    calls = {}

    class FakeClient:
        def __init__(self, api_key):
            calls["api_key"] = api_key
            self.interactions = types.SimpleNamespace(create=self.create)

        def create(self, **kwargs):
            calls["request"] = kwargs
            return types.SimpleNamespace(output_text="Evidence-based answer.")

        def close(self):
            calls["closed"] = True

    genai_module = types.ModuleType("google.genai")
    genai_module.Client = FakeClient
    errors_module = types.ModuleType("google.genai.errors")
    genai_module.errors = errors_module
    google_module = types.ModuleType("google")
    google_module.genai = genai_module
    monkeypatch.setitem(sys.modules, "google", google_module)
    monkeypatch.setitem(sys.modules, "google.genai", genai_module)
    monkeypatch.setitem(sys.modules, "google.genai.errors", errors_module)
    monkeypatch.setattr(settings, "GEMINI_API_KEY", "test-api-key")
    monkeypatch.setattr(settings, "GEMINI_MODEL", "gemini-test")

    answer = asyncio.run(gemini.generate_answer(
        "What happened?",
        [{"evidence_id": "trace-1", "source": "network_trace", "summary": "completed"}],
    ))

    assert answer == "Evidence-based answer."
    assert calls["api_key"] == "test-api-key"
    assert calls["request"]["model"] == "gemini-test"
    assert calls["request"]["store"] is False
    assert calls["request"]["timeout"] == 45
    assert "tools" not in calls["request"]
    assert calls["closed"] is True


def test_gemini_requires_api_key_without_importing_or_calling_provider(monkeypatch):
    monkeypatch.setattr(settings, "GEMINI_API_KEY", None)
    with pytest.raises(gemini.GeminiNotConfiguredError):
        asyncio.run(gemini.generate_answer("Question", []))
