# Architecture — SecWatch for OPNsense

SecWatch is a read-only monitor and auditor for OPNsense that puts language models to work on firewall data without handing them the raw data. Two boundaries make that safe and affordable:

- **Models never read raw logs.** Deterministic code parses the firewall log, condenses each time window (or sampled window) into a small structured digest, and flags windows worth a closer look. Models see only that digest, so inputs are small, bounded and predictable.
- **Models never see `config.xml`.** The file is scrubbed of secrets and reduced to an allow-listed summary before any model call.

Within those boundaries the models do the interpretive work: classifying flagged activity, explaining serious incidents with manual remediation steps, and reviewing the configuration. For the configuration audit, built-in checks flag common weaknesses and a model analysis augments them with context and prioritized fixes.

Source comments refer to the section numbers below.

```
OPNsense REST (read-only)                       Lemonade Server (your models)
  firewall log · ARP · interfaces                 opnsense-fast · opnsense-deep
  firmware status · config.xml                              ▲
        │                                                   │ one client, one path
        ▼                                                   │
  condenser ──► Stage 1 gatekeeper ──► Stage 2A (fast) ──► Stage 2B (deep, on high/critical)
  condensed      flags windows worth      verdict + triage     root cause + manual remediation
  digests        a model call
        │              │                        │
        │              └── nothing flagged: no model call, no tokens
        ▼                                       ▼
  host inventory · rule evidence         incidents (SQLite) ──► Discord · web UI
  config scrub ──► built-in checks ──► model analysis ──► audit report
```

## 0. Platform notes

SecWatch targets stock OPNsense 26.x (developed against 26.7) and any Lemonade Server exposing its OpenAI-compatible `/api/v1`.

| Area | Behaviour | Design consequence |
|---|---|---|
| Lemonade | Both `/v1/*` and `/api/v1/*` respond. `system-info`, `models`, `stats` and `health` are readable. | Default `LEMONADE_BASE_URL=http://localhost:13305/api/v1`. The UI reads those four endpoints for telemetry. |
| Cloud routing | Lemonade can route an alias to an OpenAI-compatible cloud endpoint; the provider key lives in Lemonade's own environment. | The provider key never reaches SecWatch. |
| Reasoning models | Some models spend thousands of hidden reasoning tokens by default. If reasoning exhausts `max_tokens` in JSON mode, `content` is empty and the server may answer HTTP 500. `reasoning_effort: "low"` passes through Lemonade to the backend and cuts cost sharply without changing results in our audits. | `FAST_REASONING_EFFORT` and `DEEP_REASONING_EFFORT` default to `low` (empty = omit). On HTTP 400 the call is retried once without the parameter; on HTTP 500 once with doubled `max_tokens`. Empty content is handled. |
| Cloud stats | `/stats` reports `null` tokens per second and time to first token for cloud models. | SecWatch measures its own latency and token counts and shows both; the UI tolerates nulls. |
| OPNsense API | Key/secret over HTTPS, usually a self-signed certificate. | `OPNSENSE_VERIFY_SSL=false` is supported. |
| Firewall log transport | OPNsense's chunked HTTP/1.1 encoding for `firewall/log` is intermittently malformed, and the failure rate grows with response size. | Polling uses `?digest=<cursor>`, which returns only entries newer than the cursor, so responses stay tiny. The first fetch is capped at 100 entries; GETs are retried up to 3 times. A cursor that is missing from a full response sets a gap flag, and the digest notes the undercount. |
| Audit log | The OPNsense audit log is admin-only; no grantable privilege exists. | SecWatch does not ingest login events. Brute force is inferred from firewall-log flows to login ports (§4). |

The read-only account needs only: firewall and system logs, ARP table, interfaces, firmware status and configuration backup. The exact list is in [SETUP](SETUP.md).

## 1. Cost and testability guard

All inference goes through one function, `LemonadeClient.chat_json()`, in one of two modes (an internal switch, `LLM_MODE`):

- `live` (default): calls Lemonade.
- `mock`: deterministic canned responses, no network. Used by the test suite.

Cost controls: the Stage 1 gatekeeper skips quiet windows (zero tokens); the deep model runs automatically only for `high`/`critical` incidents; repeated sightings of an incident reuse the stored verdict; `LLM_MAX_CALLS_PER_HOUR` (default 60) caps call rate; `LLM_DAILY_TOKEN_BUDGET` caps live tokens over a rolling 24 hours (the default is effectively unlimited). When a cap is hit, the UI shows a banner and incidents continue as `unknown` with their Stage 1 flags, so no alert is lost. The UI shows a persistent badge whenever `LLM_MODE` is not `live`.

## 2. Directory layout

```
opnsense-secwatch/
  README.md  LICENSE  Dockerfile  docker-compose.yml  .env.example
  app/
    main.py          FastAPI app, routes, lifespan, background loops
    config.py        pydantic settings (environment) + runtime-editable settings in SQLite
    opnsense.py      async read-only REST client
    condenser.py     log parsing, windowing, digests, Stage 1 gatekeeper
    lemonade.py      model client: chat_json, telemetry, live/mock modes, budget guard
    prompts.py       system prompts, JSON schemas, payload builders
    pipeline.py      Stage 1 → 2A → 2B orchestration, dedup, incident creation
    auditor.py       scrubber, config summary, built-in checks, model analysis, diff
    configscan.py    whole-config flattening and change detection
    hosts.py         passive device inventory and behaviour profiles
    rulehits.py      per-rule traffic evidence
    notifier.py      Discord alerts and cooldowns
    security.py      browser-boundary defences
    diagnostics.py   connection check
    dashboard.py, ui.py, templates/   Jinja2 + HTMX + Tailwind views
    db.py            SQLite schema and helpers
  docs/              SETUP, CONFIGURATION, LOCAL_MODELS, ARCHITECTURE, screenshots, api-samples/
  scripts/           set-aliases.sh
  tests/             pytest suite, hermetic (LLM_MODE=mock), fixtures/
```

The stack is deliberately small: Python 3.12, FastAPI, Jinja2 with HTMX and Tailwind (CDN, no build step), `httpx`, pydantic and stdlib `sqlite3`.

## 3. Configuration

Every setting has a default in `app/config.py` and can be overridden with an environment variable; `docs/CONFIGURATION.md` lists them all, and tests keep that list, the defaults and `docker-compose.yml` consistent. Six variables connect the services: `OPNSENSE_BASE_URL`, `OPNSENSE_API_KEY`, `OPNSENSE_API_SECRET`, `LEMONADE_BASE_URL`, `LEMONADE_API_KEY`, `DISCORD_WEBHOOK_URL`. A subset of settings (thresholds, alerting, window size) can also be changed at runtime from the Settings page and is stored in SQLite; secrets are never returned by the API (shown as set/unset).

## 4. Ingestion and condensation

**Sources.** Every window the monitor reads the firewall log (pre-parsed JSON with timestamp, action, interface, source, destination, port, protocol and rule id). Every five minutes it refreshes context: the ARP table and interface list give `ip → {hostname, MAC vendor, zone}` and `interface → LAN|WAN|OPT`.

**Start from now.** On monitor start the first fetch only primes the cursor; history is discarded, not evaluated.

**What matters.** The valuable signal is traffic the firewall *accepts* plus anything originating on the LAN. Blocked internet-to-WAN noise is counted in metrics but does not raise flags by itself. OPNsense logs passed traffic only when rule logging is on, so detection of allowed traffic is as good as the user's logging configuration (see SETUP).

**Digest (`WindowDigest`).** Each window becomes a compact JSON object:

```json
{
  "window": {"start": "ISO", "end": "ISO", "seconds": 60, "mode": "window|sample"},
  "totals": {"pass": 0, "block": 0, "block_rate": 0.0, "baseline_block_count_mean": 0.0, "baseline_block_count_std": 0.0, "block_count_delta": 0.0},
  "flows": [{"src": "ip", "src_zone": "WAN|LAN", "src_host": "name|null", "dst": "ip", "dst_zone": "…",
             "proto": "tcp|udp|icmp", "dport": 22, "action": "block|pass", "count": 14, "iface": "em1"}],
  "per_src": [{"src": "ip", "zone": "LAN", "unique_dst_ports": 40, "unique_dst_ips": 3, "blocks": 55, "passes": 2}],
  "auth_bursts": [{"src": "ip", "dst": "ip", "dport": 22, "action": "pass|block", "count": 40}],
  "outbound_lan_blocks": 0,
  "flags": ["port_scan", "host_sweep", "auth_burst", "outbound_lan_block_spike", "risky_egress",
            "block_count_anomaly", "new_dest_port", "host_fanout"],
  "samples": ["raw log line, up to ATTACH_RAW_LINES, only when flagged"]
}
```

Flows are the top 25 by count, with the remainder rolled into `other`, which bounds tokens. The baseline is a rolling deque of the last 30 windows' block counts (mean and standard deviation).

`CONDENSE_MODE=sample` evaluates one short window every `SAMPLE_INTERVAL_SEC` instead of continuously, trading coverage for cost.

**Stage 1 gatekeeper.** Plain code, no model and no tokens, decides which windows deserve a model call. It looks for the patterns below; all thresholds are configurable, and the defaults are:

| Flag | Fires when |
|---|---|
| `port_scan` | one source reaches ≥ 15 distinct destination ports in a window |
| `host_sweep` | one source reaches ≥ 10 distinct destination IPs |
| `auth_burst` | ≥ 20 connections from one source to one destination on a login port. Remote-access ports (22, 23, 21, 3389) count towards non-WAN targets; web ports (80, 443 and the WebGUI port) count only against the firewall's own addresses or when blocked, never for LAN browsing |
| `outbound_lan_block_spike` | ≥ 10 blocks with a LAN source and a WAN destination |
| `risky_egress` | ≥ 3 allowed connections from an internal host to an internet destination on a risky port (SSH excluded by default; optional DNS-bypass check) |
| `block_count_anomaly` | block count > mean + 3·max(σ, 5) and ≥ 30 above the mean, after a 10-window cold start. Windows after a polling gap never raise it |
| `new_dest_port` | an eligible host uses ≥ 3 destination `proto/port` pairs absent from its learned profile (ephemeral ports ignored) |
| `host_fanout` | an eligible host's distinct passed-destination count is far above its own history (σ rule) and ≥ 20 |

No flags (and `ALWAYS_EVALUATE=false`) means the window is stored as `quiet` and no model is called.

**Zone awareness.** Blocked WAN-to-firewall traffic alone never raises scan, sweep or block-count flags. Those need a LAN source, a WAN source hitting an exposed service, or a WAN burst at least 5× the baseline.

**Per-actor evaluation.** Flags are attributed to the source IP that caused them, producing one candidate per actor (at most 3 per window, LAN first, then by volume). Loud internet noise therefore cannot hide or merge with a LAN actor. A candidate's **signature** is a hash of its flags, source and zone transition; it drives incident dedup and the Discord cooldown.

**Benign suppression.** A signature classified `benign` is not re-evaluated for 30 minutes unless its count grows 3×.

## 5. Config auditor

**Scrubbing.** `auditor.scrub_config()` redacts any element or attribute whose name looks like a secret (passwords, hashes, keys, PSKs, tokens, certificates, community strings, and similar), any PEM block, and any long base64 blob. It prefers over-redaction to misses. More importantly, **the XML is never sent to a model**: the model receives only a JSON summary built from allow-listed fields (rules, aliases, interfaces, services, SSH, NAT, firmware flags). Tests assert that known secrets from a synthetic secret-laden config never appear in any outgoing request body.

**Built-in checks.** Rule-based checks flag common weaknesses. Each finding has an id, severity, title, detail, rule reference and fix steps. They cover any-to-any rules, management ports exposed on WAN, HTTP web interface, missing bogon/private-network blocks, empty or unused aliases, duplicate or shadowed rules, pending firmware updates, root or password SSH login on WAN, and more. The summary builder reads both OPNsense rule trees: legacy `<filter><rule>` and the MVC `<OPNsense><Firewall><Filter><rules>`.

**Model analysis.** The deep model augments the checks. It receives the summary plus the findings and returns a risk narrative, prioritized fix steps (manual UI paths only) and optional additional risks. Python validates the output: fix steps may only reference real finding ids, additional risks must cite a rule or section that exists in the summary, and unknown references are dropped. A full audit also reviews each non-empty config section in a separate call (settings capped by `AUDIT_SECTION_MAX_ENTRIES`); a change audit reviews only the changed sections. Observations are advisory: unknown paths are dropped, severity is clamped to low/medium/high, disabled items are at most low, and there are at most 8 per section.

**Risk label.** The report header shows the highest severity among the findings and the displayed observations. The stored findings and the stored rules-based risk are unchanged.

**Firmware.** Each live audit first triggers `core/firmware/check`, which makes the firewall refresh its package metadata (nothing is installed), waits up to 60 seconds, and falls back to the cached status with a plain note on failure.

**Snapshots and diffs.** Every audit stores the scrubbed summary, findings and a capped whole-config flat snapshot. A diff is a structured set-difference of rules, aliases and services; a cheap fast-model call narrates it in plain English.

**Rule evidence.** Findings that concern a rule are annotated at view time with observed traffic for that rule (§16). This evidence is never stored in audits and never sent to a model.

## 6. Model contracts

Every call uses `temperature=0` and JSON mode, with generous `max_tokens`, one repair retry on invalid JSON, and pydantic validation. On failure the incident is stored as `unknown` with its Stage 1 flags; an alert is never lost. `unknown` incidents offer a **Re-evaluate** action that reruns Stage 2A on the stored digest.

**Stage 2A (fast model, one call per candidate actor).** Input: window totals, the digest sections for that actor, the actor's flags and count, and context (topology, known hosts). Output:

```json
{"severity": "benign|low|medium|high|critical",
 "category": "port_scan|host_sweep|brute_force|lateral_movement|exfil_suspect|policy_violation|recon_noise|other",
 "confidence": 0.0, "escalate_to_deep": false,
 "title": "≤80 chars", "summary": "≤400 chars, cites src/dst/ports"}
```

The prompt encodes the product's triage policy: blocked internet noise aimed at the firewall is `benign`; scans, sweeps and repeated blocked outbound traffic from a LAN host escalate; login bursts and anomalous allowed traffic escalate; `high`/`critical` require concrete evidence in the digest; hosts, IPs and ports not in the input must never be invented. The output schema is part of the prompt text, because models otherwise invent their own keys. Categories outside the list are coerced to `other` rather than discarding the verdict.

**Stage 2B (deep model, on `high`/`critical` or on request).** Input: the digest, the 2A result, up to 5 raw log lines and up to 10 incidents from the same source in the last 24 hours. Output: root cause, attack stage, affected assets, evidence, risk, manual remediation steps (each with an OPNsense UI path) and a false-positive likelihood. The model is a read-only advisor and never claims an action was taken.

**Audit prompts.** Three prompts serve the auditor (§5): the config review and the section review use the deep alias; the diff narration uses the fast alias. All three define their exact output keys and forbid inventing rules, paths or values.

Prompts live in `app/prompts.py`; tests pin their output schemas and the rules above.

## 7. Storage (SQLite)

Short-lived connection per call (`WAL`, `busy_timeout=5000`) run through `asyncio.to_thread`; no shared connection across threads.

| Table | Purpose |
|---|---|
| `windows` | one row per window: digest, flags, status `quiet\|evaluated\|skipped_budget` |
| `incidents` | verdicts with fast and deep JSON, severity, category, `hit_count`/`last_seen`, Discord status. A repeat of the same non-benign signature within `INCIDENT_DEDUP_SEC` (600) bumps the counters instead of creating a row or calling a model |
| `benign_suppression` | drives the benign re-evaluation window. Benign verdicts are not stored as incidents |
| `notif_cooldown` | per-signature Discord cooldown; a severity increase bypasses it |
| `audits` | scrubbed snapshot, findings, review, firmware result, diff text, flat config snapshot; `kind` is `full` or `change` |
| `llm_usage` | per-call model, tokens, latency, cached flag; feeds telemetry and the budget guard |
| `rule_hits`, `rule_sources` | per-rule traffic evidence (§16) |
| `hosts`, `host_profile`, `host_samples` | device inventory and behaviour profiles (§17) |
| `settings` | runtime-editable settings |

## 8. Web UI and API

Pages: Dashboard, Incidents, Audit, Exposure, Hosts, Settings. HTMX partials refresh the live views. The JSON API mirrors them: incidents, hosts, audits and diffs, monitor control, settings, telemetry, diagnostics, rule hits, a Discord test, and `GET /healthz`. All model-sourced text is treated as untrusted and rendered with Jinja2 autoescape.

## 9. Lemonade telemetry

The Settings page shows backend and hardware (`system-info`), cloud providers, aliases with their resolved targets, live counters from `/stats`, and SecWatch's own measured latency and tokens per second per tier (cloud models report null stats; the UI shows "n/a (cloud)" next to the measured values). Aliases come from the server's alias listing, falling back to `/models?show_all=true`, because the default model list omits aliases whose target is not downloaded.

## 10. Deployment

One container, non-root user, with a `data/` volume for SQLite. `docker-compose.yml` requires Compose 2.24 or newer and declares only the six connection variables; optional overrides come from `.env` through `env_file`. For a Lemonade server on the same host, the container reaches it through `host.docker.internal`; for a remote server only `LEMONADE_BASE_URL` changes.

**Lemonade exposure.** Lemonade binds to `127.0.0.1` by default; letting a container reach it means binding to `0.0.0.0` (`lemonade config set host=0.0.0.0`). **Always set an API key first**: it is enforced on every `/api/v1/*` call, and without it an exposed Lemonade is an unauthenticated gateway to your models and any cloud account behind them. Pass the key to SecWatch as `LEMONADE_API_KEY` and restrict the port from untrusted networks.

## 11. Module map

| Component | Modules | Responsibility |
|---|---|---|
| Foundations | `config.py`, `db.py`, `opnsense.py`, `lemonade.py` | Settings, schema, read-only firewall client, model client with budgets |
| Detection | `condenser.py`, `prompts.py`, `pipeline.py`, `notifier.py`, `hosts.py`, `rulehits.py` | Digests, gatekeeper, Stage 2A/2B, dedup, inventory, evidence, Discord |
| Auditor | `auditor.py`, `configscan.py` | Scrubber, summary, checks, model review, snapshots and diffs |
| Backend | `main.py`, `security.py`, `diagnostics.py` | Lifespan, routes, runtime settings, browser-boundary defences, connection check |
| Web UI | `dashboard.py`, `ui.py`, `templates/` | Views and partials |
| Packaging | `Dockerfile`, `docker-compose.yml`, `scripts/`, `docs/` | Container, alias script, guides |

## 12. Local models

Moving inference from a cloud endpoint to local hardware (for example AMD GPU, NPU or Strix Halo systems) needs no application change, only different aliases:

```
lemonade pull <local-model>
lemonade alias add opnsense-fast <local-fast-model>
lemonade alias add opnsense-deep <local-deep-model>
```

`scripts/set-aliases.sh` wraps this and smoke-tests each alias with a small JSON call. See [LOCAL_MODELS](LOCAL_MODELS.md).

## 13. Limitations

- **Metadata only.** SecWatch sees connection records, never payloads, so it cannot judge encrypted or application-layer content.
- **Only what crosses the firewall.** Traffic between hosts on the same subnet never reaches it, and a device that neither talks through the firewall nor appears in ARP is invisible.
- **Logging dependent.** Allowed traffic is visible only for rules with logging enabled.
- **No login outcomes.** The audit log is admin-only, so brute force is inferred from connection counts to login ports; failed and successful logins cannot be told apart.
- **Per-window thresholds.** Activity spread thinly across many windows stays below scan thresholds. Host profiles and the rolling baseline partly compensate, and `CONDENSE_MODE=sample` trades coverage for cost.
- **Advisory, read-only.** Remediation is guidance for a human; nothing is blocked or changed automatically. Model output can be wrong, so every incident keeps the Stage 1 flags and digest evidence behind its verdict, and the audit report lists the rule-based findings next to the model observations.
- **Data leaves your network only if you route it there.** Digests contain IPs, ports and hostnames. With local models they stay on your hardware; if you route an alias to a cloud endpoint, digests go to that provider. Scrubbed config summaries follow the same path.
- **One firewall, one operator.** There is no multi-firewall support and no user login (see §14).

## 14. Hardening

- **Browser boundary.** The UI has no login and is meant for a trusted LAN, bound to loopback by default. The remaining browser-borne risks are CSRF against paid model calls or settings, DNS rebinding and clickjacking. Controls: a Host allowlist (IP literals, `localhost` and `ALLOWED_HOSTS`; any other hostname gets 400, which defeats rebinding); a same-origin check on state-changing methods (`Origin`/`Referer` must match `Host`, `Sec-Fetch-Site: cross-site` is rejected, header-less non-browser clients are allowed); and response headers (CSP with `frame-ancestors 'none'`, `X-Frame-Options`, `nosniff`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store` on API and partials).
- **Read-only by construction.** The firewall client uses stock read endpoints plus one POST, the firmware *check*, which only refreshes package metadata. No upgrade, update, reboot or rule-changing call exists.
- **Hostile input.** A `config.xml` containing `<!DOCTYPE` or `<!ENTITY` is rejected before parsing and capped at 5 MB. Hostile strings in log and ARP fields are only ever rendered with autoescape.
- **Bounded storage.** A retention job (at startup, then every 6 hours) prunes quiet windows after 1 day, unreferenced windows after 7, usage rows after 30, incidents after 90 and old audits beyond the latest 50. Windows referenced by a retained incident are kept, because deep dives re-read their digest.
- **No leakage in logs.** One INFO line per window, incident, deep dive and audit; never prompts, model text, secrets or webhook URLs. Poll endpoints are filtered from the access log.
- **Reproducible builds.** `requirements.txt` pins exact versions for the Python 3.12 image.

## 15. Resilience

- **Model server down.** A flagged window still produces an `unknown` incident with its Stage 1 flags; the monitor keeps running. After recovery, new activity is evaluated normally and `unknown` incidents can be re-evaluated on demand.
- **Firewall unreachable.** The monitor logs the failure, backs off, and catches up from the digest cursor without losing events; a container restart keeps the data and re-primes the cursor.
- **Catch-up windows.** A window after a polling gap holds roughly twice the events. It is marked `poll_gap`, never raises `block_count_anomaly`, and does not update the baseline.
- **Anomaly attribution.** `block_count_anomaly` attaches only to actors with a meaningful share of the window's blocks, never to unknown-zone sources.
- **Honest errors.** The last error clears after a successful poll. After an OPNsense authentication failure the remaining firewall checks are skipped, so one clear failure is shown; a Lemonade 401 is reported as a key problem rather than "did not respond"; raw exception class names never appear in the UI.

## 16. Per-rule traffic evidence

Firewall-log entries carry the rule id (`rid`). `app/rulehits.py` aggregates hits per `(rid, action, interface)` in each window (top 50 sources, top 20 destination ports), without altering the digest or any model payload.

- **Tables.** `rule_hits(session_id, window_id, ts, rid, action, interface, label, count, src_json, ports_json)` indexed on `(rid, ts)`; `rule_sources(rid, src, first_seen, last_seen, hits)` capped at 500 rows per rule, used to find sources first seen in a time range.
- **Retention.** `rule_hits` follows the window retention; `rule_sources` follows the incident retention.
- **Config join.** For rules created in the OPNsense UI, `rid` equals the rule UUID in the latest audit's config snapshot. This adds the rule's description, interface, action, endpoints, ports, enabled state and logging flag, and identifies enabled pass rules with logging off or with no observed traffic (once at least one hour has been monitored). System rules and legacy tracker rules do not join and show their log label only.

## 17. Device inventory and behaviour profiles

`app/hosts.py` keeps a passive inventory of internal devices without extra OPNsense endpoints and without altering the digest or model payloads.

- **Sources.** Non-expired ARP entries on internal interfaces, and internal-zone sources seen in closed windows. WAN, unknown-zone, firewall, multicast, broadcast, loopback and link-local addresses are excluded. Known MAC, vendor and hostname are never overwritten by empty values; MAC changes on an IP are kept as a short history.
- **Seeding and alerts.** The first inventory is seeded silently. Later unseen devices trigger one batched Discord message per window (up to 10 devices plus a count), which bypasses `DISCORD_MIN_SEVERITY`, creates no incident and makes no model call. Failed sends retry on later windows, up to 3 times.
- **Behaviour profile.** Only allowed flows from inventoried internal hosts are counted. Per host, it learns the destination `proto/port` pairs used and the per-window count of distinct destinations (last 30 windows). Learning runs after a window is evaluated, so a new behaviour is flagged in its first window, and never on `poll_gap` windows. A host becomes eligible for `new_dest_port` and `host_fanout` once its learning period (`HOST_LEARNING_HOURS`, default 24) has passed and it has at least 10 observed windows. A profiler failure leaves the window unchanged. `HOST_TRACKING=false` disables profiling and both flags.
- **Limits.** The inventory is capped at 2000 hosts and `RETENTION_HOSTS_DAYS` (90) prunes stale ones; at most 200 port keys are kept per host.
