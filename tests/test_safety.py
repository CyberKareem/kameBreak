"""Unit tests for the kameBreak safety gate."""

from __future__ import annotations

import pytest

from kamebreak.safety import REQUIRED_ACK, SafetyRefusal, check_authorization


def test_refuses_without_authorized():
    with pytest.raises(SafetyRefusal):
        check_authorization("https://widgets.example.test", authorized=False)


def test_refuses_without_scope_or_ack():
    with pytest.raises(SafetyRefusal):
        check_authorization("https://widgets.example.test", authorized=True)


def test_passes_with_host_in_scope(tmp_path):
    scope = tmp_path / "scope.txt"
    scope.write_text("widgets.example.test\n")
    reason = check_authorization(
        "https://widgets.example.test/api", True, scope_path=str(scope)
    )
    assert "scope" in reason.lower()


def test_refuses_host_not_in_scope(tmp_path):
    scope = tmp_path / "scope.txt"
    scope.write_text("other.example.test\n")
    with pytest.raises(SafetyRefusal):
        check_authorization("https://widgets.example.test", True, scope_path=str(scope))


def test_passes_with_ack_and_no_scope():
    reason = check_authorization("https://widgets.example.test", True, ack=REQUIRED_ACK)
    assert "acknowledg" in reason.lower()


def test_wrong_ack_phrase_refused():
    with pytest.raises(SafetyRefusal):
        check_authorization("https://widgets.example.test", True, ack="let me in")


def test_ack_overrides_host_missing_from_scope(tmp_path):
    scope = tmp_path / "scope.txt"
    scope.write_text("other.example.test\n")
    reason = check_authorization(
        "https://widgets.example.test", True, scope_path=str(scope), ack=REQUIRED_ACK
    )
    assert "acknowledg" in reason.lower()


def test_missing_scope_file_refuses():
    with pytest.raises(SafetyRefusal):
        check_authorization(
            "https://widgets.example.test", True, scope_path="/nonexistent/scope.txt"
        )


def test_bad_base_url_refused():
    with pytest.raises(SafetyRefusal):
        check_authorization("", True, ack=REQUIRED_ACK)
