"""The kameBreak safety gate.

A run MUST refuse unless the operator passes ``--authorized`` AND either:

  * the config's ``base_url`` host is listed in a scope allowlist file
    (``--scope scope.txt``, one host per line), OR
  * ``--authorized`` is combined with an explicit acknowledgement phrase
    (``--ack "<REQUIRED_ACK>"``).

No target host is bundled anywhere in this repository.
"""

from __future__ import annotations

import os
from typing import Optional, Set
from urllib.parse import urlparse

# The exact phrase the operator must supply to --ack as an explicit
# acknowledgement of authorization when a scope file is not used.
REQUIRED_ACK = "I have explicit written authorization to test this target"


class SafetyRefusal(Exception):
    """Raised when the safety gate refuses to run."""


def host_from_url(url: str) -> str:
    """Extract a lowercase hostname from a base_url. Raises SafetyRefusal on failure."""
    candidate = url or ""
    parsed = urlparse(candidate if "://" in candidate else "//" + candidate)
    host = parsed.hostname
    if not host:
        raise SafetyRefusal(f"Could not determine a host from base_url: {url!r}")
    return host.lower()


def load_scope(path: str) -> Set[str]:
    """Load a scope allowlist file (one host per line; '#' comments allowed)."""
    if not os.path.exists(path):
        raise SafetyRefusal(f"Scope file not found: {path}")
    hosts: Set[str] = set()
    with open(path, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            hosts.add(line.lower())
    return hosts


def check_authorization(
    base_url: str,
    authorized: bool,
    scope_path: Optional[str] = None,
    ack: Optional[str] = None,
) -> str:
    """Enforce the safety gate.

    Returns a short human-readable reason string when the run is permitted.
    Raises :class:`SafetyRefusal` (with a clear message) when it is not.
    """
    if not authorized:
        raise SafetyRefusal(
            "Refusing to run: the --authorized flag is required. kameBreak only tests "
            "systems you own or have explicit written permission to test."
        )

    host = host_from_url(base_url)

    if scope_path:
        scope = load_scope(scope_path)
        if host in scope:
            return f"authorized; host '{host}' present in scope file '{scope_path}'."
        # Host not in the scope file: allow only with an explicit acknowledgement.
        if ack is not None and ack.strip() == REQUIRED_ACK:
            return (
                f"authorized via explicit acknowledgement (host '{host}' was NOT in "
                f"scope file '{scope_path}')."
            )
        raise SafetyRefusal(
            f"Refusing to run: host '{host}' is not listed in scope file '{scope_path}'. "
            f"Add it to the scope file, or pass --ack \"{REQUIRED_ACK}\" to explicitly "
            f"acknowledge you are authorized to test this host."
        )

    # No scope file supplied: require the explicit acknowledgement phrase.
    if ack is not None and ack.strip() == REQUIRED_ACK:
        return f"authorized via explicit acknowledgement for host '{host}' (no scope file supplied)."

    raise SafetyRefusal(
        "Refusing to run: no scope file supplied and no explicit acknowledgement given. "
        f"Either pass --scope <file> containing host '{host}', or pass "
        f"--ack \"{REQUIRED_ACK}\"."
    )
