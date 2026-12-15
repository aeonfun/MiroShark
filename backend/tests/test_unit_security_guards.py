"""Unit tests for the path and webhook-target guards added for CodeQL."""

from __future__ import annotations

import os
import socket
import sys
from pathlib import Path

import pytest

_BACKEND = Path(__file__).resolve().parent.parent
if str(_BACKEND) not in sys.path:
    sys.path.insert(0, str(_BACKEND))

from app.utils.validation import safe_join  # noqa: E402
from app.services import webhook_service  # noqa: E402
from app.services.text_processor import _strip_tag_blocks  # noqa: E402


def test_safe_join_keeps_valid_ids(tmp_path):
    assert safe_join(str(tmp_path), "sim_abc123") == os.path.join(str(tmp_path), "sim_abc123")
    assert safe_join(str(tmp_path), "sim_1", "state.json").endswith(os.path.join("sim_1", "state.json"))


@pytest.mark.parametrize("bad", ["..", "../etc", "a/../../b", "/etc/passwd", ""])
def test_safe_join_rejects_escapes(tmp_path, bad):
    with pytest.raises(ValueError):
        safe_join(str(tmp_path), bad)


def test_safe_join_rejects_sibling_prefix(tmp_path):
    # ``<base>-evil`` shares the string prefix but is not inside ``<base>``.
    with pytest.raises(ValueError):
        safe_join(str(tmp_path / "data"), "../data-evil")


def _fake_resolve(ip):
    def resolver(host, port, *a, **k):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port))]
    return resolver


@pytest.mark.parametrize("ip", ["127.0.0.1", "10.0.0.5", "169.254.169.254", "192.168.1.2", "0.0.0.0"])
def test_webhook_target_blocks_internal(monkeypatch, ip):
    monkeypatch.delenv("WEBHOOK_ALLOW_PRIVATE_TARGETS", raising=False)
    monkeypatch.setattr(webhook_service.socket, "getaddrinfo", _fake_resolve(ip))
    assert webhook_service._check_webhook_target("https://hooks.example.com/x")


def test_webhook_target_allows_public(monkeypatch):
    monkeypatch.delenv("WEBHOOK_ALLOW_PRIVATE_TARGETS", raising=False)
    monkeypatch.setattr(webhook_service.socket, "getaddrinfo", _fake_resolve("93.184.216.34"))
    assert webhook_service._check_webhook_target("https://hooks.example.com/x") is None


def test_webhook_target_rejects_other_schemes(monkeypatch):
    monkeypatch.setenv("WEBHOOK_ALLOW_PRIVATE_TARGETS", "1")
    assert webhook_service._check_webhook_target("file:///etc/passwd")
    assert webhook_service._check_webhook_target("gopher://x/")


def test_webhook_target_opt_in_for_lan(monkeypatch):
    monkeypatch.setenv("WEBHOOK_ALLOW_PRIVATE_TARGETS", "1")
    assert webhook_service._check_webhook_target("http://localhost:5678/hook") is None


def test_strip_tag_blocks():
    text = "a<script>x</script>b<SCRIPT src=1>y</script >c<script>open"
    assert _strip_tag_blocks(text, "script") == "abc<script>open"
    assert _strip_tag_blocks("a<script>x</scriptx>y</script>b", "script") == "ab"
    assert _strip_tag_blocks("a<style>p{}</style>b", "style") == "ab"
