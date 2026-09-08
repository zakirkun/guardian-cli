"""Atlas Cloud provider for its OpenAI-compatible chat API."""

from __future__ import annotations

import copy
import os
from typing import Any

from ai.providers.openai_compatible_provider import OpenAICompatibleProvider


class AtlasCloudProvider(OpenAICompatibleProvider):
    """OpenAI-compatible Atlas Cloud provider with a fixed API endpoint."""

    BASE_URL = "https://api.atlascloud.ai/v1"
    DEFAULT_MODEL = "openai/gpt-5.6-luna"

    def __init__(self, config: dict[str, Any], logger):
        ai_config = config.get("ai", {})
        atlas_config = ai_config.get("atlascloud", {})
        api_key = atlas_config.get("api_key") or os.environ.get("ATLASCLOUD_API_KEY")
        if not api_key:
            raise RuntimeError(
                "ATLASCLOUD_API_KEY not found. Set the environment variable or add it to config."
            )

        provider_config = copy.deepcopy(config)
        provider_ai = provider_config.setdefault("ai", {})
        provider_ai["openai_compatible"] = {
            "base_url": self.BASE_URL,
            "model": atlas_config.get("model", self.DEFAULT_MODEL),
            "api_key": api_key,
        }

        super().__init__(provider_config, logger)
        self._retry_attempts = 1

    async def generate_with_usage(
        self,
        prompt: str,
        system_prompt: str,
        context: list | None = None,
    ) -> dict[str, Any]:
        """Generate once and report Atlas Cloud as the provider."""
        result = await super().generate_with_usage(prompt, system_prompt, context)
        result["provider"] = "atlascloud"
        return result
