"""Engine tests against a local mock server (offline, 127.0.0.1, ephemeral port).

Asserts the engine flags the vulnerable horizontal + vertical routes and does
NOT flag the properly-guarded sibling route.
"""

from __future__ import annotations

import pytest

from kamebreak.config import build_config
from kamebreak.engine import MatrixEngine
from tests.mock_server import MockServer


@pytest.fixture()
def server():
    srv = MockServer().start()
    try:
        yield srv
    finally:
        srv.stop()


def _config(base_url: str):
    return build_config(
        {
            "base_url": base_url,
            "identities": [
                {
                    "label": "alpha_admin",
                    "auth": {"Authorization": "Bearer tok-alpha-admin"},
                    "org_id": "org_alpha",
                    "privilege_level": "admin",
                },
                {
                    "label": "beta_admin",
                    "auth": {"Authorization": "Bearer tok-beta-admin"},
                    "org_id": "org_beta",
                    "privilege_level": "admin",
                },
                {
                    "label": "alpha_member",
                    "auth": {"Authorization": "Bearer tok-alpha-member"},
                    "org_id": "org_alpha",
                    "privilege_level": "standard",
                },
            ],
            "routes": [
                {
                    "method": "GET",
                    "path": "/api/orgs/{org_id}/widgets/{widget_id}",
                    "params": {"org_id": "org_alpha", "widget_id": "wdg_alpha_1001"},
                    "owner_identity": "alpha_admin",
                },
                {
                    "method": "GET",
                    "path": "/api/orgs/{org_id}/reports/{report_id}",
                    "params": {"org_id": "org_alpha", "report_id": "rpt_alpha_88"},
                    "owner_identity": "alpha_admin",
                },
                {
                    "method": "GET",
                    "path": "/api/orgs/{org_id}/settings",
                    "params": {
                        "org_id": {
                            "alpha_admin": "org_alpha",
                            "beta_admin": "org_beta",
                            "alpha_member": "org_alpha",
                        }
                    },
                    "owner_identity": "alpha_admin",
                    "min_privilege": "admin",
                },
            ],
        }
    )


def test_flags_horizontal_gap(server):
    findings = MatrixEngine(_config(server.base_url)).run()
    horizontal = [f for f in findings if f.type == "horizontal"]
    # beta_admin (different tenant) reaches alpha's widget.
    assert any(
        f.actor_label == "beta_admin" and "/widgets/" in f.route_path for f in horizontal
    ), f"expected a horizontal finding on /widgets/, got {[f.route_path for f in horizontal]}"


def test_flags_vertical_gap(server):
    findings = MatrixEngine(_config(server.base_url)).run()
    vertical = [f for f in findings if f.type == "vertical"]
    # alpha_member (standard) reaches an admin-required settings route.
    assert any(
        f.actor_label == "alpha_member" and "/settings" in f.route_path for f in vertical
    ), f"expected a vertical finding on /settings, got {[f.route_path for f in vertical]}"


def test_does_not_flag_guarded_route(server):
    findings = MatrixEngine(_config(server.base_url)).run()
    assert not any(
        "/reports/" in f.route_path for f in findings
    ), "guarded reports sibling must not be flagged"


def test_guarded_route_denies_cross_tenant(server):
    engine = MatrixEngine(_config(server.base_url))
    engine.run()
    report_entries = [r for r in engine.request_log if "/reports/" in r.url]
    # The cross-tenant caller (beta_admin) is denied on the guarded route.
    assert any(r.status == 403 for r in report_entries)


def test_cross_tenant_widget_similarity_high(server):
    findings = MatrixEngine(_config(server.base_url)).run()
    widget = [f for f in findings if "/widgets/" in f.route_path]
    assert widget
    assert widget[0].similarity >= 0.9


def test_auth_token_redacted_in_evidence(server):
    findings = MatrixEngine(_config(server.base_url)).run()
    for f in findings:
        assert "tok-alpha-admin" not in f.evidence_body
        assert "tok-beta-admin" not in f.evidence_body
