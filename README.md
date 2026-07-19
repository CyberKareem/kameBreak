# kameBreak

> **⚠️ AUTHORIZED USE ONLY — only test systems you own or have explicit written permission to test.**
> kameBreak sends authenticated requests as multiple identities to probe for
> broken authorization. Running it against systems you are not authorized to
> test may be illegal and is **solely your responsibility**. The tool refuses to
> run without an explicit authorization gate (see [Safety gate](#safety-gate)).
> No target host is bundled anywhere in this repository.

kameBreak is a multi-tenant **authorization testing harness**. You describe a set
of identities (auth headers + tenant + privilege level) and a set of routes, and
kameBreak builds a matrix: it replays every route as every identity and looks for
two classes of broken access control:

- **Horizontal / cross-tenant (IDOR / BOLA)** — a non-owner identity from a
  *different tenant* receives a success-like response for a resource it does not
  own. Judged by similar status + high response-body similarity
  (`difflib.SequenceMatcher`) and/or the response echoing resource ids that
  belong to another tenant.
- **Vertical / privilege escalation** — an identity whose `privilege_level` is
  *below* a route's declared `min_privilege` still receives a success-like
  response.

Findings are **suspected** authorization gaps for a human to verify — not
auto-confirmed vulnerabilities.

---

## Install

```bash
# from the repo root
python -m pip install -e .            # runtime (requests, PyYAML) + `kamebreak` command
python -m pip install -e ".[dev]"     # also install test deps (pytest, Flask)

# or without installing the package:
python -m pip install -r requirements-dev.txt
```

Requires Python 3.9+.

---

## Usage

```bash
kamebreak run --config config.yaml --authorized --scope scope.txt \
    [--ack "<phrase>"] [--json findings.json] [--html report.html] \
    [--similarity 0.9] [--success-statuses 200,201,204] [--timeout 15]
```

The `--help` output and a startup banner both repeat the authorized-use notice.

| Flag | Purpose |
|------|---------|
| `--config` | Path to the YAML config (required). |
| `--authorized` | **Required.** Assert you are authorized to test the target. |
| `--scope` | Scope allowlist file (one host per line). The `base_url` host must appear here. |
| `--ack "<phrase>"` | Explicit acknowledgement, used when the host is not in a scope file. Must equal the exact required phrase (shown in `--help`). |
| `--json PATH` | Write structured JSON findings. |
| `--html PATH` | Write a self-contained HTML report (inline CSS, no external assets). |
| `--similarity` | Body-similarity threshold for horizontal detection (default `0.9`). |
| `--success-statuses` | Comma-separated success codes (default `200,201,204`). |
| `--timeout` | Per-request timeout in seconds (default `15`). |

Exit codes: `0` ok, `2` config/engine error, `3` safety refusal.

### Example

```bash
kamebreak run \
  --config examples/config.example.yaml \
  --authorized \
  --scope examples/scope.example.txt \
  --json out/findings.json \
  --html out/report.html
```

---

## Safety gate

The run **refuses** unless you pass `--authorized` **AND** one of:

1. the config's `base_url` host is listed in the `--scope` allowlist file, **or**
2. you pass `--ack "<phrase>"` with the exact required acknowledgement phrase
   (printed in `--help`) — the escape hatch for hosts not managed via a scope file.

Refusals print a clear message and exit non-zero. This is a guardrail, not a
license: only ever point kameBreak at systems you are authorized to test.

---

## Config reference

```yaml
base_url: "https://widgets.example.test"   # placeholder — change to your authorized target

identities:
  - label: alpha_admin                 # unique label
    auth:                              # a mapping of header name -> value
      Authorization: "Bearer <token>"
    org_id: org_alpha                  # tenant_id or org_id (either key accepted)
    privilege_level: admin             # integer, or one of: low | standard | admin

routes:
  - method: GET
    path: "/api/orgs/{org_id}/widgets/{widget_id}"   # template with {vars}
    params:                            # shared scalar OR per-identity mapping
      org_id: org_alpha
      widget_id: wdg_alpha_1001
    owner_identity: alpha_admin        # identity that legitimately owns the resource
    min_privilege: admin               # optional; the privilege the route should require
```

- **`params`** values may be a **shared scalar** (used for every identity) or a
  **per-identity mapping** (`{ <identity-label>: <value> }`, with optional `*` /
  `default` fallback keys). The **owner's** params render the probed target URL;
  the engine then replays that URL as every other identity.
- **`privilege_level`** and **`min_privilege`** accept an integer or one of
  `low` (1), `standard` (2), `admin` (3).
- **`owner_identity`** must match one of the identity `label`s.

### Programmatic use

```python
from kamebreak.config import load_config
from kamebreak.engine import MatrixEngine
from kamebreak.safety import check_authorization

config = load_config("config.yaml")
check_authorization(config.base_url, authorized=True, scope_path="scope.txt")
findings = MatrixEngine(config, similarity_ratio=0.9).run()
```

---

## The CVE-2026-59979-style sibling-route pattern (generic)

kameBreak's horizontal detector is shaped around a common cross-tenant broken
authorization pattern (described here **generically**, with no reference to any
real product):

> Two **sibling** endpoints live under the same resource tree. One path enforces
> an organization/tenant permission check; the **sibling** path is
> **authentication-only** and looks records up by a **request-supplied id**
> **without** filtering by organisation/tenant. Any authenticated user — even one
> from a *different* tenant — can therefore read another tenant's records simply
> by supplying their id.

In [`examples/config.example.yaml`](examples/config.example.yaml) this is modelled
by two siblings under `/api/orgs/{org_id}/...`:

- a **guarded** `.../reports/{report_id}` route (a control — expected to deny a
  different-tenant caller, so it is **not** flagged), and
- an **auth-only** `.../widgets/{widget_id}` sibling (the vulnerable shape — a
  different-tenant identity gets a success-like body, so kameBreak **flags** it).

The vertical example (`.../settings` with `min_privilege: admin`) covers the
privilege-escalation class: a route that authenticates and tenant-scopes the
caller but forgets to enforce the required privilege level.

> Related CVE identifiers referenced generically: **CVE-2026-59979**
> (cross-tenant broken authorization / IDOR). This tool detects that *shape*; it
> does not target or reference any specific vendor, product, or host.

---

## Tests

```bash
pytest
```

The suite starts a local Flask mock server on `127.0.0.1` (ephemeral port,
offline) that intentionally exposes one horizontal gap and one vertical gap plus
a properly-guarded sibling. It asserts the engine flags the vulnerable routes,
does **not** flag the guarded one, and that the safety gate refuses without
`--authorized`.

---

## License

MIT — see [LICENSE](LICENSE). Copyright (c) 2026 Abdullah Kareem (CyberKareem),
[github.com/CyberKareem](https://github.com/CyberKareem).
