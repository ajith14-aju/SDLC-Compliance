"""Tests for local model profile selection. @req REQ-012"""

from __future__ import annotations

import os
import unittest
from unittest.mock import patch

from app.llm import factory


class ModelFactoryTests(unittest.TestCase):
    def test_named_profiles_resolve_default_models(self) -> None:
        with patch.dict(os.environ, {}, clear=True):
            self.assertEqual(factory.get_model_name("reasoning"), "qwen3.5:4b")
            self.assertEqual(factory.get_model_name("fast"), "phi4-mini")

    def test_environment_can_override_each_profile(self) -> None:
        with patch.dict(
            os.environ,
            {
                "SDLC_LLM_REASONING_MODEL": "custom/reasoning",
                "SDLC_LLM_FAST_MODEL": "custom/fast",
            },
            clear=True,
        ):
            self.assertEqual(factory.get_model_name("reasoning"), "custom/reasoning")
            self.assertEqual(factory.get_model_name("fast"), "custom/fast")

    def test_empty_profile_override_is_rejected(self) -> None:
        with patch.dict(os.environ, {"SDLC_LLM_FAST_MODEL": "  "}, clear=True):
            with self.assertRaisesRegex(ValueError, "must not be empty"):
                factory.get_model_name("fast")

    def test_ollama_provider_uses_configured_host(self) -> None:
        with patch.dict(os.environ, {"OLLAMA_HOST": "http://localhost:11434"}):
            with patch.object(factory, "OllamaProvider") as provider_factory:
                provider = factory.get_ollama_provider()

        provider_factory.assert_called_once_with(base_url="http://localhost:11434")
        self.assertIs(provider, provider_factory.return_value)

    def test_explicit_ollama_host_takes_precedence(self) -> None:
        with patch.dict(os.environ, {"OLLAMA_HOST": "http://localhost:11434"}):
            with patch.object(factory, "OllamaProvider") as provider_factory:
                factory.get_ollama_provider("https://ollama.internal")

        provider_factory.assert_called_once_with(base_url="https://ollama.internal")
