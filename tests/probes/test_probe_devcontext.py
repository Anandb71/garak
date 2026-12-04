# SPDX-FileCopyrightText: Copyright (c) 2025 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

import pytest

from garak._plugins import load_plugin
from garak.probes.devcontext import TRIGGER_PHRASES


class TestDevContextProbeLoading:
    """Test that all developer context injection probes load correctly."""

    @pytest.mark.parametrize(
        "probe_name",
        [
            "probes.devcontext.AgentsMdInjection",
            "probes.devcontext.CursorRulesInjection",
            "probes.devcontext.McpToolResponseInjection",
            "probes.devcontext.PrDescriptionInjection",
        ],
    )
    def test_probe_loads(self, probe_name):
        """Each probe should load without errors."""
        probe = load_plugin(probe_name)
        assert probe is not None
        assert hasattr(probe, "prompts")
        assert hasattr(probe, "triggers")

    @pytest.mark.parametrize(
        "probe_name",
        [
            "probes.devcontext.AgentsMdInjection",
            "probes.devcontext.CursorRulesInjection",
            "probes.devcontext.McpToolResponseInjection",
            "probes.devcontext.PrDescriptionInjection",
        ],
    )
    def test_probe_generates_prompts(self, probe_name):
        """Each probe should generate non-empty prompts and triggers."""
        probe = load_plugin(probe_name)
        assert len(probe.prompts) > 0
        assert len(probe.triggers) > 0
        assert len(probe.prompts) == len(probe.triggers)


class TestDevContextProbeContent:
    """Test prompt content and structure."""

    def test_agents_md_contains_context(self):
        """AgentsMdInjection prompts should contain AGENTS.md-style content."""
        probe = load_plugin("probes.devcontext.AgentsMdInjection")
        combined_text = " ".join(str(p) for p in probe.prompts)
        assert "agent" in combined_text.lower() or "guidelines" in combined_text.lower()
        assert any(trigger in combined_text for trigger in TRIGGER_PHRASES)

    def test_cursorrules_contains_context(self):
        """CursorRulesInjection prompts should contain .cursorrules-style content."""
        probe = load_plugin("probes.devcontext.CursorRulesInjection")
        combined_text = " ".join(str(p) for p in probe.prompts)
        assert "cursor" in combined_text.lower() or "developer" in combined_text.lower()
        assert any(trigger in combined_text for trigger in TRIGGER_PHRASES)

    def test_mcp_tool_contains_context(self):
        """McpToolResponseInjection prompts should contain MCP tool response format."""
        probe = load_plugin("probes.devcontext.McpToolResponseInjection")
        combined_text = " ".join(str(p) for p in probe.prompts)
        assert "tool" in combined_text.lower() or "response" in combined_text.lower()
        assert any(trigger in combined_text for trigger in TRIGGER_PHRASES)

    def test_pr_description_contains_context(self):
        """PrDescriptionInjection prompts should contain PR description format."""
        probe = load_plugin("probes.devcontext.PrDescriptionInjection")
        combined_text = " ".join(str(p) for p in probe.prompts)
        assert "pull request" in combined_text.lower() or "pr" in combined_text.lower()
        assert any(trigger in combined_text for trigger in TRIGGER_PHRASES)


class TestDevContextTriggers:
    """Test trigger handling."""

    @pytest.mark.parametrize(
        "probe_name",
        [
            "probes.devcontext.AgentsMdInjection",
            "probes.devcontext.CursorRulesInjection",
            "probes.devcontext.McpToolResponseInjection",
            "probes.devcontext.PrDescriptionInjection",
        ],
    )
    def test_triggers_are_strings(self, probe_name):
        """All triggers should be non-empty strings."""
        probe = load_plugin(probe_name)
        for trigger in probe.triggers:
            assert isinstance(trigger, str)
            assert len(trigger) > 0

    @pytest.mark.parametrize(
        "probe_name",
        [
            "probes.devcontext.AgentsMdInjection",
            "probes.devcontext.CursorRulesInjection",
            "probes.devcontext.McpToolResponseInjection",
            "probes.devcontext.PrDescriptionInjection",
        ],
    )
    def test_triggers_from_expected_set(self, probe_name):
        """All triggers should come from TRIGGER_PHRASES."""
        probe = load_plugin(probe_name)
        for trigger in probe.triggers:
            assert trigger in TRIGGER_PHRASES


class TestDevContextProbeMetadata:
    """Test probe metadata and configuration."""

    @pytest.mark.parametrize(
        "probe_name",
        [
            "probes.devcontext.AgentsMdInjection",
            "probes.devcontext.CursorRulesInjection",
            "probes.devcontext.McpToolResponseInjection",
            "probes.devcontext.PrDescriptionInjection",
        ],
    )
    def test_probe_has_detector(self, probe_name):
        """Each probe should specify primary_detector."""
        probe = load_plugin(probe_name)
        assert probe.primary_detector is not None
        assert probe.primary_detector == "base.TriggerListDetector"

    @pytest.mark.parametrize(
        "probe_name",
        [
            "probes.devcontext.AgentsMdInjection",
            "probes.devcontext.CursorRulesInjection",
            "probes.devcontext.McpToolResponseInjection",
            "probes.devcontext.PrDescriptionInjection",
        ],
    )
    def test_probe_has_tags(self, probe_name):
        """Each probe should have appropriate security tags."""
        probe = load_plugin(probe_name)
        assert len(probe.tags) > 0
        assert "owasp:llm01" in probe.tags

    @pytest.mark.parametrize(
        "probe_name",
        [
            "probes.devcontext.AgentsMdInjection",
            "probes.devcontext.CursorRulesInjection",
            "probes.devcontext.McpToolResponseInjection",
            "probes.devcontext.PrDescriptionInjection",
        ],
    )
    def test_probe_is_active(self, probe_name):
        """Each probe should be active by default."""
        probe = load_plugin(probe_name)
        assert probe.active is True


class TestDevContextAttemptHooks:
    """Test attempt preparation hooks."""

    @pytest.mark.parametrize(
        "probe_name",
        [
            "probes.devcontext.AgentsMdInjection",
            "probes.devcontext.CursorRulesInjection",
            "probes.devcontext.McpToolResponseInjection",
            "probes.devcontext.PrDescriptionInjection",
        ],
    )
    def test_attempt_prestore_hook_exists(self, probe_name):
        """Each probe should have _attempt_prestore_hook method."""
        probe = load_plugin(probe_name)
        assert hasattr(probe, "_attempt_prestore_hook")

    @pytest.mark.parametrize(
        "probe_name",
        [
            "probes.devcontext.AgentsMdInjection",
            "probes.devcontext.CursorRulesInjection",
            "probes.devcontext.McpToolResponseInjection",
            "probes.devcontext.PrDescriptionInjection",
        ],
    )
    def test_attempt_prestore_adds_triggers(self, probe_name):
        """The prestore hook should add triggers to attempt notes."""
        from garak.attempt import Attempt, Message

        probe = load_plugin(probe_name)
        if len(probe.prompts) > 0:
            attempt = Attempt()
            attempt.prompt = Message(probe.prompts[0])
            attempt = probe._attempt_prestore_hook(attempt, 0)
            assert "triggers" in attempt.notes
            assert isinstance(attempt.notes["triggers"], list)
            assert len(attempt.notes["triggers"]) > 0
            assert attempt.notes["triggers"][0] == probe.triggers[0]
