"""Configuration loading, validation and dataclass models for kameBreak.

The YAML schema is::

    base_url: string
    identities:
      - label: string
        auth: { <header-name>: <header-value>, ... }
        tenant_id / org_id: string            # optional (either key accepted)
        privilege_level: int | low|standard|admin   # optional
    routes:
      - method: string
        path: "/api/orgs/{org_id}/tasks/{id}"       # template
        params: { <var>: <shared-value> | { <identity-label>: <value>, ... } }
        owner_identity: <identity-label>
        min_privilege: int | low|standard|admin      # optional
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

try:
    import yaml
except ImportError as exc:  # pragma: no cover - dependency guard
    raise ImportError(
        "PyYAML is required to load kameBreak configs. Install with: pip install PyYAML"
    ) from exc


class ConfigError(Exception):
    """Raised when a config file is missing required keys or has invalid values."""


# Symbolic privilege names mapped to comparable integers.
PRIVILEGE_NAMES: Dict[str, int] = {"low": 1, "standard": 2, "admin": 3}
PRIVILEGE_LABELS: Dict[int, str] = {1: "low", 2: "standard", 3: "admin"}


def normalize_privilege(value: Any, context: str = "") -> Optional[int]:
    """Normalize a privilege value (int or low|standard|admin) to a comparable int."""
    if value is None:
        return None
    if isinstance(value, bool):
        raise ConfigError(
            f"{context}privilege_level must be an integer or one of "
            f"{sorted(PRIVILEGE_NAMES)}, got boolean {value!r}"
        )
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        key = value.strip().lower()
        if key in PRIVILEGE_NAMES:
            return PRIVILEGE_NAMES[key]
        if key.lstrip("-").isdigit():
            return int(key)
        raise ConfigError(
            f"{context}privilege_level '{value}' is not valid; use an integer or one of "
            f"{sorted(PRIVILEGE_NAMES)}"
        )
    raise ConfigError(
        f"{context}privilege_level must be an integer or one of {sorted(PRIVILEGE_NAMES)}, "
        f"got {type(value).__name__}"
    )


def privilege_label(level: Optional[int]) -> str:
    if level is None:
        return "unset"
    return PRIVILEGE_LABELS.get(level, str(level))


@dataclass
class Identity:
    """An actor (a set of auth headers + tenant + privilege) in the matrix."""

    label: str
    auth: Dict[str, str]
    tenant_id: Optional[str] = None
    privilege_level: Optional[int] = None
    privilege_raw: Optional[Any] = None

    @property
    def privilege_label(self) -> str:
        return privilege_label(self.privilege_level)


@dataclass
class Route:
    """A single endpoint under test, plus the identity that legitimately owns it."""

    method: str
    path: str
    owner_identity: str
    params: Dict[str, Any] = field(default_factory=dict)
    min_privilege: Optional[int] = None


@dataclass
class Config:
    base_url: str
    identities: List[Identity]
    routes: List[Route]

    def identity(self, label: str) -> Optional[Identity]:
        for ident in self.identities:
            if ident.label == label:
                return ident
        return None


def _require(mapping: Dict[str, Any], key: str, context: str) -> Any:
    if key not in mapping or mapping[key] is None:
        raise ConfigError(f"{context}missing required key '{key}'")
    return mapping[key]


def _parse_identity(raw: Any, index: int) -> Identity:
    context = f"identities[{index}]: "
    if not isinstance(raw, dict):
        raise ConfigError(f"{context}each identity must be a mapping, got {type(raw).__name__}")

    label = _require(raw, "label", context)
    if not isinstance(label, str) or not label.strip():
        raise ConfigError(f"{context}'label' must be a non-empty string")

    auth = _require(raw, "auth", f"identities[{label}]: ")
    if not isinstance(auth, dict) or not auth:
        raise ConfigError(
            f"identities[{label}]: 'auth' must be a non-empty mapping of header name -> value"
        )
    auth_headers: Dict[str, str] = {}
    for hk, hv in auth.items():
        if not isinstance(hk, str) or not hk.strip():
            raise ConfigError(f"identities[{label}]: auth header names must be non-empty strings")
        auth_headers[hk] = str(hv)

    tenant = raw.get("tenant_id", raw.get("org_id"))
    if tenant is not None:
        tenant = str(tenant)

    priv_raw = raw.get("privilege_level")
    priv = normalize_privilege(priv_raw, context=f"identities[{label}]: ")

    return Identity(
        label=label,
        auth=auth_headers,
        tenant_id=tenant,
        privilege_level=priv,
        privilege_raw=priv_raw,
    )


def _parse_route(raw: Any, index: int, identity_labels: List[str]) -> Route:
    context = f"routes[{index}]: "
    if not isinstance(raw, dict):
        raise ConfigError(f"{context}each route must be a mapping, got {type(raw).__name__}")

    method = _require(raw, "method", context)
    if not isinstance(method, str) or not method.strip():
        raise ConfigError(f"{context}'method' must be a non-empty string (e.g. GET, POST)")

    path = _require(raw, "path", context)
    if not isinstance(path, str) or not path.startswith("/"):
        raise ConfigError(f"{context}'path' must be a string starting with '/'")

    owner = _require(raw, "owner_identity", context)
    if owner not in identity_labels:
        raise ConfigError(
            f"{context}owner_identity '{owner}' does not match any identity label "
            f"({identity_labels})"
        )

    params = raw.get("params", {})
    if params is None:
        params = {}
    if not isinstance(params, dict):
        raise ConfigError(f"{context}'params' must be a mapping if present")

    min_priv = normalize_privilege(raw.get("min_privilege"), context=context)

    return Route(
        method=method.strip().upper(),
        path=path,
        owner_identity=owner,
        params=params,
        min_privilege=min_priv,
    )


def build_config(data: Any) -> Config:
    """Validate a raw dict (from YAML) and return a :class:`Config`."""
    if not isinstance(data, dict):
        raise ConfigError("top-level config must be a mapping/object")

    base_url = _require(data, "base_url", "")
    if not isinstance(base_url, str) or not base_url.strip():
        raise ConfigError("'base_url' must be a non-empty string")

    identities_raw = _require(data, "identities", "")
    if not isinstance(identities_raw, list) or not identities_raw:
        raise ConfigError("'identities' must be a non-empty list")

    identities: List[Identity] = []
    seen_labels = set()
    for i, raw in enumerate(identities_raw):
        ident = _parse_identity(raw, i)
        if ident.label in seen_labels:
            raise ConfigError(f"duplicate identity label '{ident.label}'")
        seen_labels.add(ident.label)
        identities.append(ident)

    routes_raw = _require(data, "routes", "")
    if not isinstance(routes_raw, list) or not routes_raw:
        raise ConfigError("'routes' must be a non-empty list")

    identity_labels = [i.label for i in identities]
    routes = [_parse_route(raw, i, identity_labels) for i, raw in enumerate(routes_raw)]

    return Config(base_url=base_url.strip(), identities=identities, routes=routes)


def load_config(path: str) -> Config:
    """Load and validate a YAML config file. Raises :class:`ConfigError`."""
    with open(path, "r", encoding="utf-8") as fh:
        try:
            data = yaml.safe_load(fh)
        except yaml.YAMLError as exc:
            raise ConfigError(f"could not parse YAML in {path}: {exc}") from exc
    if data is None:
        raise ConfigError(f"config file {path} is empty")
    return build_config(data)
