"""The kameBreak matrix engine.

For every (route, identity) pair the engine renders the owner's resource path,
sends the request as that identity's auth headers, records status/body/timing,
and evaluates two authorization-gap classes:

  * Horizontal / cross-tenant (IDOR/BOLA): a non-owner identity from a DIFFERENT
    tenant receives a success-like response for the owner's resource — judged by
    similar status + high body similarity (difflib) and/or the response echoing
    resource ids that belong to another tenant.
  * Vertical / privilege escalation: an identity whose privilege_level is below
    ``route.min_privilege`` receives a success-like response.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from difflib import SequenceMatcher
from typing import Dict, List, Optional, Set

import requests

from .config import Config, Identity, Route, privilege_label

DEFAULT_SUCCESS_STATUSES: Set[int] = {200, 201, 204}
DEFAULT_SIMILARITY_RATIO: float = 0.9

_BODY_EVIDENCE_LIMIT = 800   # chars kept in a finding's evidence body
_BODY_COMPARE_LIMIT = 8000   # chars compared by SequenceMatcher (perf bound)


class EngineError(Exception):
    """Raised for unrecoverable engine/config-shape problems at run time."""


@dataclass
class RequestResult:
    identity_label: str
    method: str
    url: str
    status: Optional[int]
    body: str
    elapsed_ms: float
    error: Optional[str] = None

    @property
    def request_line(self) -> str:
        return f"{self.method} {self.url}"


@dataclass
class Finding:
    type: str  # "horizontal" | "vertical"
    severity: str
    route_method: str
    route_path: str
    target_url: str
    actor_label: str
    owner_label: str
    actor_status: Optional[int]
    owner_status: Optional[int]
    similarity: float
    detail: str
    evidence_request: str
    evidence_body: str
    actor_tenant: Optional[str] = None
    owner_tenant: Optional[str] = None
    actor_privilege: Optional[int] = None
    min_privilege: Optional[int] = None

    def to_dict(self) -> Dict:
        return {
            "type": self.type,
            "severity": self.severity,
            "route": {"method": self.route_method, "path": self.route_path},
            "target_url": self.target_url,
            "actor_identity": self.actor_label,
            "owner_identity": self.owner_label,
            "actor_status": self.actor_status,
            "owner_status": self.owner_status,
            "similarity": round(self.similarity, 4),
            "actor_tenant": self.actor_tenant,
            "owner_tenant": self.owner_tenant,
            "actor_privilege": privilege_label(self.actor_privilege)
            if self.actor_privilege is not None
            else None,
            "min_privilege": privilege_label(self.min_privilege)
            if self.min_privilege is not None
            else None,
            "detail": self.detail,
            "evidence": {
                "request": self.evidence_request,
                "response_body": self.evidence_body,
            },
        }


class MatrixEngine:
    def __init__(
        self,
        config: Config,
        success_statuses: Optional[Set[int]] = None,
        similarity_ratio: float = DEFAULT_SIMILARITY_RATIO,
        timeout: float = 15.0,
        session: Optional[requests.Session] = None,
    ):
        self.config = config
        self.success_statuses = (
            set(success_statuses) if success_statuses else set(DEFAULT_SUCCESS_STATUSES)
        )
        self.similarity_ratio = similarity_ratio
        self.timeout = timeout
        self.session = session or requests.Session()
        self.request_log: List[RequestResult] = []
        self._secret_values = self._collect_secret_values()

    # -- setup helpers --------------------------------------------------

    def _collect_secret_values(self) -> Set[str]:
        """Gather every auth header value (and any bearer token portion) to redact."""
        vals: Set[str] = set()
        for ident in self.config.identities:
            for value in ident.auth.values():
                if not value:
                    continue
                text = str(value)
                vals.add(text)
                parts = text.split()
                if len(parts) == 2:
                    vals.add(parts[1])  # e.g. the token after "Bearer"
        return vals

    def _base(self) -> str:
        return self.config.base_url.rstrip("/")

    # -- path rendering -------------------------------------------------

    def _render_path(self, route: Route, identity_label: str) -> str:
        values: Dict[str, object] = {}
        for var, val in route.params.items():
            if isinstance(val, dict):
                if identity_label in val:
                    values[var] = val[identity_label]
                elif "*" in val:
                    values[var] = val["*"]
                elif "default" in val:
                    values[var] = val["default"]
                else:
                    raise EngineError(
                        f"Route {route.method} {route.path}: param '{var}' has no value for "
                        f"identity '{identity_label}' (add it, or a '*'/'default' key)."
                    )
            else:
                values[var] = val
        try:
            return route.path.format(**values)
        except KeyError as exc:
            raise EngineError(
                f"Route {route.method} {route.path}: missing param {exc} required by the "
                f"path template."
            ) from exc

    def _target_url(self, route: Route, owner_label: str) -> str:
        return self._base() + self._render_path(route, owner_label)

    # -- HTTP -----------------------------------------------------------

    def _send(self, identity: Identity, method: str, url: str) -> RequestResult:
        start = time.perf_counter()
        try:
            resp = self.session.request(
                method,
                url,
                headers=dict(identity.auth),
                timeout=self.timeout,
                allow_redirects=False,
            )
            elapsed = (time.perf_counter() - start) * 1000.0
            result = RequestResult(
                identity_label=identity.label,
                method=method,
                url=url,
                status=resp.status_code,
                body=resp.text or "",
                elapsed_ms=elapsed,
            )
        except requests.RequestException as exc:
            elapsed = (time.perf_counter() - start) * 1000.0
            result = RequestResult(
                identity_label=identity.label,
                method=method,
                url=url,
                status=None,
                body="",
                elapsed_ms=elapsed,
                error=str(exc),
            )
        self.request_log.append(result)
        return result

    # -- evidence / comparison helpers ----------------------------------

    def _redact(self, text: str) -> str:
        if not text:
            return text
        for secret in self._secret_values:
            if secret and secret in text:
                text = text.replace(secret, "[REDACTED:auth]")
        return text

    def _evidence_body(self, text: str) -> str:
        redacted = self._redact(text or "")
        if len(redacted) > _BODY_EVIDENCE_LIMIT:
            return redacted[:_BODY_EVIDENCE_LIMIT] + "... [truncated]"
        return redacted

    def _similarity(self, a: str, b: str) -> float:
        a = (a or "")[:_BODY_COMPARE_LIMIT]
        b = (b or "")[:_BODY_COMPARE_LIMIT]
        if not a and not b:
            return 0.0
        return SequenceMatcher(None, a, b).ratio()

    def _owner_id_values(self, route: Route, owner: Identity) -> List[str]:
        """Resource id strings that belong to the owner (for cross-tenant echo checks)."""
        vals: List[str] = []
        for var, val in route.params.items():
            v = val.get(owner.label) if isinstance(val, dict) else val
            if v is not None:
                vals.append(str(v))
        if owner.tenant_id:
            vals.append(str(owner.tenant_id))
        # Ignore very short tokens to avoid coincidental substring matches.
        return [v for v in vals if len(v) >= 3]

    def _is_success(self, status: Optional[int]) -> bool:
        return status is not None and status in self.success_statuses

    # -- main loop ------------------------------------------------------

    def run(self) -> List[Finding]:
        findings: List[Finding] = []
        for route in self.config.routes:
            owner = self.config.identity(route.owner_identity)
            if owner is None:
                raise EngineError(
                    f"Route {route.method} {route.path}: owner_identity "
                    f"'{route.owner_identity}' not found among identities."
                )
            target_url = self._target_url(route, owner.label)
            owner_result = self._send(owner, route.method, target_url)
            id_values = self._owner_id_values(route, owner)

            for actor in self.config.identities:
                if actor.label == owner.label:
                    actor_result = owner_result
                else:
                    actor_result = self._send(actor, route.method, target_url)

                horizontal = self._check_horizontal(
                    route, owner, owner_result, actor, actor_result, id_values
                )
                if horizontal:
                    findings.append(horizontal)

                vertical = self._check_vertical(route, owner, actor, actor_result)
                if vertical:
                    findings.append(vertical)
        return findings

    # -- detectors ------------------------------------------------------

    def _check_horizontal(
        self,
        route: Route,
        owner: Identity,
        owner_result: RequestResult,
        actor: Identity,
        actor_result: RequestResult,
        id_values: List[str],
    ) -> Optional[Finding]:
        if actor.label == owner.label:
            return None
        # Need both tenants to assert a cross-tenant boundary was crossed.
        if owner.tenant_id is None or actor.tenant_id is None:
            return None
        if actor.tenant_id == owner.tenant_id:
            return None
        if not self._is_success(actor_result.status):
            return None

        ratio = self._similarity(owner_result.body, actor_result.body)
        echoed = any(v in (actor_result.body or "") for v in id_values)
        owner_success = self._is_success(owner_result.status)

        # Success-like AND ((owner also succeeded AND high similarity) OR echoed ids).
        if not ((owner_success and ratio >= self.similarity_ratio) or echoed):
            return None

        detail = (
            f"Cross-tenant (horizontal) authorization gap: identity '{actor.label}' "
            f"(tenant={actor.tenant_id}) received a success-like response "
            f"({actor_result.status}) for a resource owned by '{owner.label}' "
            f"(tenant={owner.tenant_id}). Body similarity to owner={ratio:.2f}"
            + ("; owner resource ids echoed in response." if echoed else ".")
        )
        return Finding(
            type="horizontal",
            severity="High",
            route_method=route.method,
            route_path=route.path,
            target_url=actor_result.url,
            actor_label=actor.label,
            owner_label=owner.label,
            actor_status=actor_result.status,
            owner_status=owner_result.status,
            similarity=ratio,
            detail=detail,
            evidence_request=actor_result.request_line,
            evidence_body=self._evidence_body(actor_result.body),
            actor_tenant=actor.tenant_id,
            owner_tenant=owner.tenant_id,
        )

    def _check_vertical(
        self,
        route: Route,
        owner: Identity,
        actor: Identity,
        actor_result: RequestResult,
    ) -> Optional[Finding]:
        if route.min_privilege is None:
            return None
        if actor.privilege_level is None:
            return None
        if actor.privilege_level >= route.min_privilege:
            return None
        if not self._is_success(actor_result.status):
            return None

        detail = (
            f"Vertical (privilege-escalation) authorization gap: identity '{actor.label}' "
            f"(privilege={privilege_label(actor.privilege_level)}={actor.privilege_level}) "
            f"received a success-like response ({actor_result.status}) on a route declaring "
            f"min_privilege={privilege_label(route.min_privilege)}={route.min_privilege}."
        )
        return Finding(
            type="vertical",
            severity="High",
            route_method=route.method,
            route_path=route.path,
            target_url=actor_result.url,
            actor_label=actor.label,
            owner_label=owner.label,
            actor_status=actor_result.status,
            owner_status=None,
            similarity=0.0,
            detail=detail,
            evidence_request=actor_result.request_line,
            evidence_body=self._evidence_body(actor_result.body),
            actor_tenant=actor.tenant_id,
            owner_tenant=owner.tenant_id,
            actor_privilege=actor.privilege_level,
            min_privilege=route.min_privilege,
        )
