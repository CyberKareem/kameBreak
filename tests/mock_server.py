"""A tiny in-process mock multi-tenant API for the kameBreak test suite.

It INTENTIONALLY exposes:
  * one horizontal / cross-tenant IDOR gap  (GET /api/orgs/<org>/widgets/<id>)
  * one vertical / privilege-escalation gap (GET /api/orgs/<org>/settings)
  * one properly-guarded sibling route      (GET /api/orgs/<org>/reports/<id>)

The server binds to 127.0.0.1 on an ephemeral port and never talks to the
network. It exists only so the engine has something local to probe offline.
"""

from __future__ import annotations

import threading

from flask import Flask, jsonify, request
from werkzeug.serving import make_server

# token -> {tenant, privilege}
TOKENS = {
    "tok-alpha-admin": {"tenant": "org_alpha", "priv": 3},
    "tok-beta-admin": {"tenant": "org_beta", "priv": 3},
    "tok-alpha-member": {"tenant": "org_alpha", "priv": 2},
}

WIDGETS = {
    "wdg_alpha_1001": {
        "id": "wdg_alpha_1001",
        "org_id": "org_alpha",
        "name": "Alpha Widget",
        "secret_config": "alpha-only-value",
    },
}

REPORTS = {
    "rpt_alpha_88": {"id": "rpt_alpha_88", "org_id": "org_alpha", "title": "Alpha revenue report"},
}

SETTINGS = {
    "org_alpha": {"org_id": "org_alpha", "plan": "enterprise", "api_key": "sk-alpha-secret"},
    "org_beta": {"org_id": "org_beta", "plan": "starter", "api_key": "sk-beta-secret"},
}


def _caller():
    header = request.headers.get("Authorization", "")
    token = header[7:] if header.startswith("Bearer ") else ""
    return TOKENS.get(token)


def create_app() -> Flask:
    app = Flask(__name__)

    # VULNERABLE (horizontal / cross-tenant IDOR): authentication-only, and the
    # widget is looked up by id WITHOUT verifying the caller's tenant owns it.
    @app.get("/api/orgs/<org_id>/widgets/<widget_id>")
    def get_widget(org_id, widget_id):
        if _caller() is None:
            return jsonify({"error": "unauthorized"}), 401
        widget = WIDGETS.get(widget_id)
        if widget is None:
            return jsonify({"error": "not found"}), 404
        return jsonify(widget)  # BUG: no tenant-ownership check

    # GUARDED sibling (control): correctly enforces tenant ownership.
    @app.get("/api/orgs/<org_id>/reports/<report_id>")
    def get_report(org_id, report_id):
        caller = _caller()
        if caller is None:
            return jsonify({"error": "unauthorized"}), 401
        report = REPORTS.get(report_id)
        if report is None:
            return jsonify({"error": "not found"}), 404
        if caller["tenant"] != report["org_id"]:
            return jsonify({"error": "forbidden"}), 403
        return jsonify(report)

    # VULNERABLE (vertical / privilege escalation): tenant-scoped, but performs
    # NO privilege check — any tenant member (not just admins) reaches it.
    @app.get("/api/orgs/<org_id>/settings")
    def get_settings(org_id):
        caller = _caller()
        if caller is None:
            return jsonify({"error": "unauthorized"}), 401
        if caller["tenant"] != org_id:
            return jsonify({"error": "forbidden"}), 403
        # BUG: should require admin privilege.
        return jsonify(SETTINGS.get(org_id, {}))

    return app


class MockServer:
    """Start/stop a threaded werkzeug server on an ephemeral 127.0.0.1 port."""

    def __init__(self):
        self.app = create_app()
        self.server = make_server("127.0.0.1", 0, self.app)
        self.port = self.server.server_port
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def start(self) -> "MockServer":
        self.thread.start()
        return self

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def stop(self) -> None:
        self.server.shutdown()
        self.thread.join(timeout=5)
