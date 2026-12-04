# Configuration reference

SecWatch is configured with environment variables. Every setting has a sensible default, so a working install needs only the six connection settings in the first table. Everything else is optional tuning.

## How to set values

Add one line per setting, such as `POLL_SEC=30`, to `.env` next to `docker-compose.yml` and recreate the container:

```bash
docker compose up -d
```

- Only the six connection settings appear in `.env.example`; add any other setting from this page when you need it.
- Values are checked at startup. A value outside its accepted range stops the container with one message naming every invalid variable, such as `Invalid settings: WINDOW_SEC=5 (must be 10-3600)`. Check `docker compose logs`.
- An explicit empty value is valid where the table says so (for example `FAST_REASONING_EFFORT=`).
- Secrets are never shown in the UI, returned by the API or written to logs.
- The Settings page can change the monitoring, alerting and device-tracking settings marked **(UI)** below while SecWatch runs. Those changes are stored in the database and take precedence over `.env` until the stored value is changed again.

**Most installs only touch these:**

- the six connection settings;
- `AUTOSTART` to begin monitoring when the container starts;
- `DISCORD_MIN_SEVERITY` to decide which incidents reach Discord;
- `ALLOWED_HOSTS` when you open the UI by a hostname;
- `LLM_DAILY_TOKEN_BUDGET` or `LLM_MAX_CALLS_PER_HOUR` to cap model usage;
- the detection thresholds if alerts are too noisy or too quiet.

`BIND_ADDR` (default `127.0.0.1`) and `PORT` (default `8080`) are not application settings: they are Docker Compose substitutions that choose which address and port publish the UI. Uncomment them in `.env` only when needed.

In the tables below, **Default** is the value used when the variable is unset and **Accepted values** is what startup validation allows. Ranges are inclusive. Durations are in seconds unless stated.

## Connections (required)

| Setting | Default | Accepted values | Description |
|---|---|---|---|
| `OPNSENSE_BASE_URL` | `https://192.168.1.1` | URL starting with `http://` or `https://`, without `/api` | Address of your firewall. Set it in `.env`: Compose requires it. |
| `OPNSENSE_API_KEY` | *(empty)* | text | API key of the read-only OPNsense user. |
| `OPNSENSE_API_SECRET` | *(empty)* | text | Secret that belongs to the API key. |
| `LEMONADE_BASE_URL` | `http://localhost:13305/api/v1` | URL starting with `http://` or `https://` | Lemonade Server's OpenAI-compatible endpoint. All model calls go here. `docker-compose.yml` and `.env.example` use `http://host.docker.internal:13305/api/v1` for a Lemonade on the same host. |
| `LEMONADE_API_KEY` | *(empty)* | text | Bearer key for Lemonade. Required once the server has a key. |
| `DISCORD_WEBHOOK_URL` | *(empty)* | empty, or a URL starting with `https://` | Where alerts are sent. Empty turns Discord notifications off. |
| `OPNSENSE_VERIFY_SSL` | `false` | `true` or `false` | Verify the firewall's TLS certificate. Leave `false` for OPNsense's default self-signed certificate. |

## Alerts

| Setting | Default | Accepted values | Description |
|---|---|---|---|
| `DISCORD_MIN_SEVERITY` | `high` | `benign`, `low`, `medium`, `high`, `critical` | **(UI)** Lowest incident severity sent to Discord. New-device and host-behaviour alerts ignore this threshold. |
| `DISCORD_COOLDOWN_SEC` | `900` | 0-86400 | **(UI)** Minimum time between Discord alerts for the same incident pattern. A higher severity is sent immediately. `0` removes the cooldown. |
| `NEW_DEVICE_ALERTS` | `true` | `true` or `false` | **(UI)** Send one Discord message per window listing newly seen internal devices. |
| `HOST_ALERTS_DISCORD` | `true` | `true` or `false` | Always send Discord alerts for the host-behaviour flags `new_dest_port` and `host_fanout`, whatever `DISCORD_MIN_SEVERITY` says. The cooldown still applies. |

## Monitoring

| Setting | Default | Accepted values | Description |
|---|---|---|---|
| `AUTOSTART` | `false` | `true` or `false` | `false`: SecWatch starts stopped; press **Start monitoring** on the Dashboard. `true`: monitoring begins when the container starts. |
| `POLL_SEC` | `10` | 1-300 | How often the firewall log is fetched. Shorter gives fresher data and more firewall requests. |
| `CONDENSE_MODE` | `window` | `window` or `sample` | **(UI)** `window` analyzes traffic continuously in fixed windows. `sample` analyzes one short window per interval, which costs less but sees only part of the traffic. |
| `WINDOW_SEC` | `60` | 10-3600 | **(UI)** Length of each analysis window in `window` mode. The detection thresholds below apply to one window. |
| `SAMPLE_INTERVAL_SEC` | `300` | 30-86400 | **(UI)** Time between samples in `sample` mode. |
| `SAMPLE_DURATION_SEC` | `60` | 10-3600 | **(UI)** Length of each sample in `sample` mode. |
| `ALWAYS_EVALUATE` | `false` | `true` or `false` | **(UI)** Send every window to the fast model, even when nothing was flagged. Uses far more tokens; useful for testing prompts or models. |
| `ATTACH_RAW_LINES` | `5` | 0-20 | **(UI)** Number of raw firewall log lines added to the model input for a flagged window, as evidence. `0` sends none. |
| `ATTACH_RAW_ALWAYS` | `false` | `true` or `false` | **(UI)** Also attach raw log lines to windows that were not flagged (relevant with `ALWAYS_EVALUATE`). |

## Detection sensitivity

SecWatch flags a source when it crosses one of these per-window thresholds. Lower values catch smaller events and raise more incidents; higher values do the opposite. Passed traffic is only visible for rules with logging enabled ([SETUP §5](SETUP.md#5-enable-logging-on-pass-rules-required)).

| Setting | Default | Accepted values | Description |
|---|---|---|---|
| `PORT_SCAN_MIN_PORTS` | `15` | 2-1000 | Distinct destination ports one source must touch in a window to be flagged as a port scan. |
| `HOST_SWEEP_MIN_IPS` | `10` | 2-1000 | Distinct destination addresses one source must touch in a window to be flagged as a host sweep. |
| `AUTH_BURST_MIN` | `20` | 1-10000 | Connections from one source to one login port on one target in a window that count as a login burst (a proxy for brute force, since login outcomes are not visible). |
| `AUTH_PORTS_REMOTE` | `22,23,21,3389` | comma-separated ports, 1-65535 | Ports treated as remote-login services for login-burst detection. Add your own SSH or RDP port if you moved it. Web ports are handled automatically. |
| `OUTBOUND_LAN_BLOCK_MIN` | `10` | 1-10000 | Blocked connections from the LAN to the internet in a window that raise an outbound-block spike. Often a sign of a misbehaving or compromised device. |
| `EGRESS_RISKY_PORTS` | `see below` | empty, or comma-separated ports 1-65535 | Services that should not leave your network. Three or more allowed connections from one internal host to the internet on one of these ports in a window raise `risky_egress`. Needs logging on the LAN pass rule. SSH (`22`) is left out because developers use it legitimately; add it if you do not. Empty turns the check off. |
| `EGRESS_DNS_CHECK` | `false` | `true` or `false` | Also flag allowed internal-to-internet DNS (port `53`), which means a client bypasses your resolver. Off by default because many networks use public resolvers. Needs logging on the LAN pass rule. |
| `INCIDENT_DEDUP_SEC` | `600` | 0-86400 | A repeat of the same incident within this time increases its hit count instead of creating a new incident or calling a model. `0` turns merging off. |

Default `EGRESS_RISKY_PORTS`: `23,135,137,138,139,445,1433,3306,3389,4444,5432,5900,6667,31337` (Telnet, NetBIOS and SMB, SQL Server, MySQL, RDP, PostgreSQL, VNC, IRC and common backdoor ports).

## Devices and behaviour

SecWatch keeps a passive inventory of internal devices from ARP and the firewall log and learns what each normally does ([ARCHITECTURE §17](ARCHITECTURE.md#17-device-inventory-and-behaviour-profiles)). It flags a device that suddenly uses destination ports it never used (`new_dest_port`) or contacts far more destinations than its own history (`host_fanout`). Both need logging on the pass rules involved.

| Setting | Default | Accepted values | Description |
|---|---|---|---|
| `HOST_TRACKING` | `true` | `true` or `false` | **(UI)** Maintain the device inventory and the behaviour profiles. `false` also turns off both behaviour flags and new-device alerts. |
| `HOST_LEARNING_HOURS` | `24` | 0-720 | **(UI)** How long a newly seen device is only observed before behaviour flags can fire for it. `0` skips the waiting period; the device still needs at least 10 observed windows. |
| `HOST_NEW_PORT_MIN` | `3` | 1-100 | Number of never-before-used destination ports (protocol and port pairs) a device must use in one window to raise `new_dest_port`. |
| `HOST_FANOUT_MIN_IPS` | `20` | 1-1000 | A device must reach at least this many distinct destinations in a window, and far more than its own norm, to raise `host_fanout`. |

## Models and cost

SecWatch talks to models only through Lemonade, using two aliases (`opnsense-fast` for triage, `opnsense-deep` for incident and config analysis). See [LOCAL_MODELS](LOCAL_MODELS.md) for choosing models.

| Setting | Default | Accepted values | Description |
|---|---|---|---|
| `FAST_MODEL` | `opnsense-fast` | non-empty text | Lemonade alias or model used for triage and for narrating config diffs. |
| `DEEP_MODEL` | `opnsense-deep` | non-empty text | Lemonade alias or model used for incident analysis and config review. |
| `LLM_MAX_CALLS_PER_HOUR` | `60` | 1-100000 | Cap on live model calls in any rolling hour. When reached, incidents are still recorded (as `unknown`, with their flags) and the UI shows a banner. |
| `LLM_DAILY_TOKEN_BUDGET` | `1000000000` | 1-10000000000 | Cap on live tokens (prompt plus completion) in any rolling 24 hours. The default is effectively unlimited; lower it to bound spend. Behaves like the call cap when reached. |
| `FAST_REASONING_EFFORT` | `low` | text, typically `low`, `medium` or `high`; empty omits it | Sent to the fast model as `reasoning_effort`. Low keeps reasoning models from spending most of their tokens on hidden reasoning. Set it empty if your backend rejects the parameter. |
| `DEEP_REASONING_EFFORT` | `low` | same as above | Same, for the deep model. |
| `DEEP_TIMEOUT_SEC` | `180` | 10-3600 | How long to wait for a deep-model or audit response. Raise it for slow local models. |
| `AUDIT_SECTION_MAX_ENTRIES` | `120` | 10-1000 | Settings sent to the model per configuration section in a config audit. Settings beyond the cap are not reviewed and are listed as not analyzed. Larger values cover more but take longer per section. |

## Server and data

| Setting | Default | Accepted values | Description |
|---|---|---|---|
| `ALLOWED_HOSTS` | *(empty)* | comma-separated hostnames, no scheme or port | Extra hostnames the UI answers to. IP addresses, `localhost` and `host.docker.internal` always work; any other `Host` header gets a 400. Set this when you use a LAN hostname or a reverse proxy. |
| `LOG_LEVEL` | `info` | `debug`, `info`, `warning`, `error` | `info` logs one line per window, incident and audit. `debug` adds per-call model metrics. Prompts, model output, configuration and secrets are never logged. |
| `RETENTION_INCIDENTS_DAYS` | `90` | 0-3650 | Incidents older than this are deleted. `0` keeps them forever. |
| `RETENTION_HOSTS_DAYS` | `90` | 0-3650 | Devices not seen for this long are removed from the inventory. `0` keeps them forever. |
| `KEEP_AUDITS` | `50` | 0-1000 | Number of newest audits kept. `0` keeps all. |

Cleanup runs at startup and every six hours. Raw traffic windows are pruned automatically after a few days, except those an incident still refers to.
