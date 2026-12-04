# Setup

This guide takes you from nothing to a running deployment. You need an OPNsense firewall (26.x) with the API enabled, a [Lemonade Server](https://lemonade-server.ai/docs/) reachable from the host that will run SecWatch, and Docker with Compose v2 (>= 2.24).

## 1. OPNsense read-only API user

SecWatch only reads from OPNsense. Give it its own least-privilege account; this takes about five minutes.

1. **System → Access → Groups → Add.** Create a group (for example `secwatch`) with exactly these privileges:
   - Diagnostics: ARP Table (`page-diagnostics-arptable`)
   - Diagnostics: Configuration History (`page-diagnostics-configurationhistory`)
   - Diagnostics: Backup/Restore (`page-diagnostics-backup-restore`)
   - Diagnostics: Logs: Firewall General (`page-diagnostics-logs-firewall-general`)
   - Diagnostics: Logs: Firewall Live View (`page-diagnostics-logs-firewall-dynamic`)
   - Diagnostics: Logs: Firewall Plain View (`page-diagnostics-logs-firewall-plain`)
   - Diagnostics: Logs: Firewall Summary (`page-diagnostics-logs-firewall-summary`)
   - Diagnostics: Logs: System (`page-diagnostics-logs-system`)
   - Status: Interfaces (`page-status-interfaces`)
   - System: Firmware (`page-system-firmware-manualupdate`)
2. **System → Access → Users → Add.** Create a user in that group with a long random password. The password is never used by SecWatch.
3. Edit the user and add an **API key**. OPNsense downloads the key and secret once; keep them for `.env` in step 3.

The backup privilege is how SecWatch reads `config.xml` for the audit. That file contains password hashes, keys and certificates, so SecWatch scrubs it before analysis and never sends the XML itself to a model; only a filtered summary leaves the machine. Each audit also triggers an update *check*: the firewall contacts its update mirrors and refreshes its package metadata; nothing is installed.

## 2. Lemonade Server

SecWatch sends all inference to Lemonade and needs two model aliases from it. Install and configure Lemonade by following its [official documentation](https://lemonade-server.ai/docs/): installation, supported hardware, downloading models, and, if you want cloud-hosted models, its cloud configuration.

**Create the aliases.** Pick a small instruct model with reliable JSON output for `opnsense-fast`, and a larger model with at least an 8k context window for `opnsense-deep`. Names come from `lemonade list`.

```bash
lemonade alias add opnsense-fast <fast-model>
lemonade alias add opnsense-deep <deep-model>
```

`scripts/set-aliases.sh --fast <model> --deep <model>` does the same and also checks the result with a test call. See [LOCAL_MODELS.md](LOCAL_MODELS.md) for model guidance.

**Let the container reach Lemonade.** Lemonade listens on `127.0.0.1` by default. If SecWatch runs in Docker on the same host:

1. Set an API key for the Lemonade service (see its docs; with the Debian package this is `LEMONADE_API_KEY` in `/etc/default/lemond`, then restart `lemond`).
2. Change the bind address with `lemonade --api-key <key> config set host=0.0.0.0`. The bind address is a Lemonade setting, not an environment variable.
3. Block port 13305 from networks you don't trust.

Never expose Lemonade without an API key: anyone who can reach it could use your models, and your cloud account if aliases point at one.

## 3. Configure and start SecWatch

```bash
git clone <repo-url> opnsense-secwatch && cd opnsense-secwatch
cp .env.example .env
```

Edit `.env` and fill in the connection values. `DISCORD_WEBHOOK_URL` is optional; leave it empty to turn Discord alerts off.

```ini
OPNSENSE_BASE_URL=https://<firewall address>
OPNSENSE_API_KEY=<key from step 1>
OPNSENSE_API_SECRET=<secret from step 1>
LEMONADE_BASE_URL=http://host.docker.internal:13305/api/v1
LEMONADE_API_KEY=<the Lemonade key>
DISCORD_WEBHOOK_URL=
```

```bash
docker compose up -d
```

Open http://localhost:8080. This needs Docker Compose 2.24 or newer.

- The UI has no login, so the port is bound to loopback. To reach it from another machine, set `BIND_ADDR=0.0.0.0` in `.env`, add the hostname you use to `ALLOWED_HOSTS`, and keep it on a trusted network.
- OPNsense uses a self-signed certificate by default, so `OPNSENSE_VERIFY_SSL` defaults to `false`. Set it to `true` once the firewall has a certificate you trust.
- Everything else is optional; see [CONFIGURATION.md](CONFIGURATION.md).

## 4. Verify and start

Open **Settings → Connection check** and press **Run checks**. It reads each OPNsense endpoint once and checks Lemonade and the two aliases. Every row is ok, warning, failed or skipped, with a hint under anything that needs attention. It makes no model calls and changes nothing; the same data is available as JSON from `GET /api/diagnostics`.

- **A 403 from OPNsense** names the exact privilege to add to the group from step 1.
- **Pass-rule logging** is the row to act on first. It is a warning when no passed traffic is being logged, and SecWatch needs those logs for most of its detection (step 5).
- **Test models** is a separate button that sends one small request per alias, so it uses a few tokens.

Then open the **Dashboard** and press **Start monitoring**. SecWatch starts stopped unless `AUTOSTART=true`. Each start begins a fresh session from the current time, and **Stop monitoring** ends it. The first few windows build a baseline; findings then appear on **Incidents**, where you can dismiss or clear them. Open **Audit** and run an audit for findings and fix steps for your configuration.

The other pages:

- **Exposure** shows which WAN-facing pass rules actually pass traffic, how many distinct and new sources reach them, and which enabled pass rules have logging off or no traffic. Rule details come from the latest audit, so run one first.
- **Hosts** lists internal devices seen in the OPNsense ARP table and firewall log. On the first run, devices found in the first window are treated as already known, so you are not flooded with new-device alerts; devices that appear later are reported once. Each device is observed for `HOST_LEARNING_HOURS` (default 24) before behaviour flags can fire for it.

## 5. Enable logging on pass rules (required)

OPNsense logs blocked traffic by default, which is mostly internet noise that is counted rather than the focus of alerting. Allowed connections are not logged unless you turn on logging per rule. Without pass-rule logs, SecWatch cannot see abuse of services you expose or traffic crossing your internal interfaces (same-subnet traffic never reaches the firewall). Enabling logging on the pass rules below is required for useful detection.

In the OPNsense web UI, edit each rule, check **Log packets that are handled by this rule**, save, and click **Apply changes**:

- **Every WAN rule that exposes a service** (`Firewall → Rules → WAN`): e.g. SSH, VPN, or web ports you intentionally permit.
- **Port-forward rules** (`Firewall → NAT → Port Forward`): edit each port-forward rule and its associated filter rule.
- **Every LAN and OPT allow rule** (`Firewall → Rules → LAN` / `OPT*`): including the default **Default allow LAN to any** rule.

## 6. Lemonade on a separate host

No compose change is needed. In `.env`:

```ini
LEMONADE_BASE_URL=http://<lemonade-host>:13305/api/v1
LEMONADE_API_KEY=<key>
```

On the Lemonade host, do step 2 (API key and bind address) and allow port 13305 only from the SecWatch host.

## 7. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| Connection check shows a 403 for an endpoint | The API user lacks a privilege. The hint names it; add it to the group from step 1. |
| Lemonade returns 401 | Wrong or missing `LEMONADE_API_KEY`. The Lemonade CLI needs `--api-key` too. |
| Container cannot reach Lemonade | Lemonade is still bound to `127.0.0.1`. See step 2. |
| Incidents show severity `unknown` | Lemonade was unreachable when they were created. Their Stage 1 flags are kept; open the incident and press **Re-evaluate** once Lemonade is back. |
| Lemonade answers HTTP 500 with `type must be string, but is null` | A reasoning model used its whole token budget on hidden reasoning. Keep `FAST_REASONING_EFFORT` / `DEEP_REASONING_EFFORT` at `low`. |
| Lemonade rejects `reasoning_effort` | Set `FAST_REASONING_EFFORT` and `DEEP_REASONING_EFFORT` to empty. |
| `RemoteProtocolError` or chunk errors from OPNsense | An OPNsense HTTP bug that worsens with page size. The client keeps pages small and retries. |
| TLS errors to OPNsense | Self-signed certificate. Set `OPNSENSE_VERIFY_SSL=false` or install a trusted certificate. |
| 400 `Host not allowed` | You opened the UI by a hostname. Add it to `ALLOWED_HOSTS` and restart. |
| 403 `Cross-origin request blocked` | The browser sent an `Origin` for a different host. Open the UI at the address you configured. |
| Banner says the LLM budget is reached | `LLM_MAX_CALLS_PER_HOUR` or `LLM_DAILY_TOKEN_BUDGET` was hit. Raise it or wait for the window to roll. |
| Incidents page is empty | The page says whether monitoring is running and how far baseline learning has progressed. If nothing is monitored, open the Connection check. |
| Aliases show as unresolved | The alias target is not available in Lemonade. Check `lemonade alias list` and `lemonade list`. |
