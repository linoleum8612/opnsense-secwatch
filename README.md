# SecWatch for OPNsense

**Your firewall sees everything. SecWatch tells you what matters, using AI that runs on your own hardware.**

SecWatch turns OPNsense's firewall log and configuration into a short list of findings you can act on: who is scanning you, which device started behaving strangely, what is leaving your network that should not, and which firewall settings put you at risk. It plugs into an existing OPNsense install with one API user and a few environment variables, and it talks to models only through your own [Lemonade Server](https://github.com/lemonade-sdk/lemonade): local on supported AMD hardware, or routed to a cloud endpoint you choose.

SecWatch watches the traffic your firewall **allows** and denies that originate inside your network; blocked internet noise is counted, not alerted.

![Dashboard during a live session](docs/screenshots/dashboard.png)

## Why it exists

OPNsense is one of the most popular open-source firewalls, running everywhere from home labs to small-business networks. It logs a great deal and explains very little. Most of its users have no security team, no SIEM and no time to read logs, and the usual answer is to run nothing at all.

Continuous monitoring is exactly the kind of work that suits local AI. It never stops, it is repetitive, and the data is private. Sending a home or office network's traffic to a hosted service is a poor trade; running it on a local model costs nothing per token and keeps the data in the building. SecWatch is built to make that practical:

- **Models never read raw logs.** Code first condenses each time window into a small, non-repetitive digest of counts, top flows and flagged sources. A model sees the digest, not thousands of log lines.
- **Models never see `config.xml`.** The file is scrubbed of passwords, keys and certificates and reduced to an allow-listed summary before any model call.
- **Quiet windows cost nothing.** Windows with nothing notable are not sent to a model at all, repeats of the same incident are merged, and hourly and daily token caps bound the rest. A small fast model triages; a larger one is called only for incidents that deserve it.

The result is continuous monitoring that fits the token budget and context window of a modest local model.

## What it does

- **Log triage.** Detection code flags port scans, host sweeps, login bursts, outbound-block spikes, risky services leaving the LAN on allowed rules, and learned per-host changes: a device using destination ports it never used, or contacting far more destinations than its own history. A fast model classifies what was flagged, and a deeper model explains serious incidents and suggests manual remediation.
- **Config audit.** Built-in checks flag common weaknesses (any-to-any rules, exposed management ports, an HTTP web interface, shadowed rules, pending firmware and more), and a model analysis augments them with prioritized fix steps and a plain-English diff between audits.
- **Exposure view.** Which rules actually pass traffic, from where, on which ports, and which sources are new.
- **Device inventory.** New devices on your network, reported once, plus a learned profile of what each normally does.
- **Alerts.** Incidents are stored in SQLite and sent to Discord with deduplication and cooldowns.
- **Your models.** All inference goes to your Lemonade Server through two aliases, `opnsense-fast` and `opnsense-deep`. Point them at local or cloud models without changing SecWatch.

SecWatch never changes your firewall. It uses the stock OPNsense REST API with a least-privilege account, needs no plugins or extra packages on the firewall, and shows remediation as manual steps.

## Screenshots

> **About these screenshots.** They come from a test OPNsense firewall representative of following rule set (web, mail, SSH and VPN services published to the internet, and normal LAN-to-internet access). Virtual hosts are used to simulate malware or intruder, running port scans, host sweeps, brute-force login attempts and outbound connections to untrusted services. The incidents, deep analyses and audit are real output from SecWatch and live models.

**Incidents.** Each incident carries the fast model's verdict, the detection flags and evidence, and, for serious ones, a deep analysis with manual fix steps.

![Incident with deep analysis](docs/screenshots/incidents.png)

**Config audit.** Built-in checks and model analysis, with fix steps, observed traffic for the rule involved, and history you can compare.

![Config audit](docs/screenshots/auditor.png)

**Exposure and devices.** Which rules pass traffic from outside, and which devices the network has seen.

| Exposure | Hosts |
|---|---|
| ![Exposure view](docs/screenshots/exposure.png) | ![Hosts view](docs/screenshots/hosts.png) |

**Settings.** Monitoring and alerting controls that change at runtime.

![Settings](docs/screenshots/settings.png)

## Requirements

- OPNsense 26.x with the API enabled
- A Lemonade Server reachable from the machine that runs SecWatch
- Docker with Compose v2 (>= 2.24)

## Quick start

1. **Create an API user in OPNsense.** A dedicated user in a group with ten read privileges, plus an API key. [SETUP §1](docs/SETUP.md#1-opnsense-read-only-api-user) lists them.
2. **Set up Lemonade.** Install it from its [documentation](https://lemonade-server.ai/docs/) and alias two models as `opnsense-fast` and `opnsense-deep` ([SETUP §2](docs/SETUP.md#2-lemonade-server)).
3. **Configure and start SecWatch.**

   ```bash
   git clone <repo-url> opnsense-secwatch && cd opnsense-secwatch
   cp .env.example .env      # fill in the OPNSENSE_* and LEMONADE_* values
   docker compose up -d
   ```

4. **Check, then start.** Open http://localhost:8080, go to **Settings → Connection check** and press **Run checks** (also `GET /api/diagnostics`). It tells you what to fix, including which OPNsense privilege is missing. Then press **Start monitoring** on the Dashboard.
5. **Turn on logging for your pass rules.** OPNsense does not log allowed traffic by default, and most of SecWatch's value comes from it ([SETUP §5](docs/SETUP.md#5-enable-logging-on-pass-rules-required)).

## Configuration

SecWatch is configured with environment variables in `.env`. The six connection settings in `.env.example` are all a working install needs. The ones you may add:

| Variable | Purpose |
|---|---|
| `AUTOSTART` | Start monitoring when the container starts |
| `DISCORD_MIN_SEVERITY` | Lowest severity sent to Discord (default `high`) |
| `ALLOWED_HOSTS`, `BIND_ADDR` | Only if you open the UI from another machine |
| `LLM_DAILY_TOKEN_BUDGET`, `LLM_MAX_CALLS_PER_HOUR` | Cap model usage |

Every setting has a default, a documented range and a startup check; the full list is in the [configuration reference](docs/CONFIGURATION.md).

## Security

- Use a dedicated OPNsense account with only the privileges listed in the setup guide.
- `config.xml` is scrubbed before analysis, and models only receive a filtered summary, never the file.
- The web UI has no login. It binds to `127.0.0.1` by default and rejects unexpected `Host` headers and cross-site requests. Expose it only on a trusted network.
- If you expose Lemonade to the container, set an API key first.
- Secrets are never logged or returned by the API.
- Report vulnerabilities privately, see [SECURITY.md](SECURITY.md).

## Limitations

- **No payload inspection.** SecWatch sees firewall connection metadata only; it does not inspect packet payloads or encrypted content.
- **Same-subnet traffic is invisible.** Traffic between two hosts on the same subnet stays on the local network and never reaches the firewall.
- **No login events.** The OPNsense audit log is admin-only, so brute force is inferred from connection counts to login ports, not from login outcomes.
- **Passed traffic requires rule logging.** OPNsense does not log passed traffic by default. Detection of exposed-service abuse and LAN behaviour **requires** logging on the pass rules involved ([SETUP §5](docs/SETUP.md#5-enable-logging-on-pass-rules-required)).
- **Per-window detection.** Traffic spread slowly across multiple `WINDOW_SEC` windows (default 60 s) stays below per-window scan thresholds.
- **Advisory only.** SecWatch reports and suggests; it never blocks, changes rules or applies fixes.
- **One firewall, no login.** It monitors a single OPNsense instance, and the UI has no authentication of its own.
- **Model quality varies.** Small local models can misjudge an incident. What gets flagged comes from detection code, so a weak model degrades the severity and explanation, not what is noticed.
- **Cloud models report no tokens per second** in Lemonade's stats. SecWatch shows its own measured latency and token counts instead.

## Roadmap

- **TLS and authentication** for the web UI, so it can be exposed safely beyond a trusted network.
- **Suricata integration** to triage same-subnet LAN traffic that never reaches the firewall.
- **Discord-driven actions**, such as acknowledging an incident or proposing a firewall change for approval from the alert itself.

## Documentation

- [Setup guide](docs/SETUP.md): installation, OPNsense privileges, troubleshooting
- [Configuration reference](docs/CONFIGURATION.md): every setting, its default and accepted values
- [Choosing and switching models](docs/LOCAL_MODELS.md)
- [Architecture](docs/ARCHITECTURE.md): design, data flow, model contracts and limitations

## Development

```bash
pip install -r requirements.txt -r requirements-dev.txt
ruff check .
LLM_MODE=mock pytest -q --cov=app --cov-fail-under=85
```

The test suite runs offline and ignores any local `.env`. See [CONTRIBUTING.md](CONTRIBUTING.md) for the ground rules. Stack: Python 3.12, FastAPI, Jinja2, HTMX, Tailwind (CDN), `httpx`, `pydantic`, SQLite.

## License

[MIT](LICENSE). Copyright (c) 2026 linoleum8612.

*OPNsense® is a registered trademark of Deciso B.V. SecWatch for OPNsense is an independent project, not affiliated with or endorsed by Deciso B.V. or the OPNsense project.*
