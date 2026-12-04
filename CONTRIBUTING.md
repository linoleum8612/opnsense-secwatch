# Contributing

Thanks for helping out. Bug reports, fixes and documentation improvements are welcome.

## Set up

```bash
pip install -r requirements.txt -r requirements-dev.txt
ruff check .
LLM_MODE=mock pytest -q --cov=app --cov-fail-under=85
```

Python 3.12. The tests run offline (`LLM_MODE=mock`) and ignore any local `.env`. Lint and tests must pass,
and coverage must stay at or above 85 %.

## Rules the code must keep

- **Read-only.** Never change OPNsense rules or configuration. The only permitted POST besides read queries is
  the firmware update check (`core/firmware/check`). Never call an upgrade, update or reboot endpoint.
- **All model calls go through Lemonade Server** (`LEMONADE_BASE_URL`), using the `opnsense-fast` and
  `opnsense-deep` aliases. Never call a model provider directly.
- **Models never see raw logs or `config.xml`.** Logs are condensed into digests; the configuration is scrubbed
  of passwords, keys, hashes and certificates and summarized first.
- **Stock OPNsense APIs only.** No dependency on Suricata, Zenarmor or CrowdSec.
- **Keep it small.** Python, FastAPI, Jinja2 + HTMX, `httpx`, `pydantic` and stdlib `sqlite3`. No frontend build step.

## Pull requests

- One change per pull request, with tests for new behaviour. New settings need a default in `app/config.py`
  and an entry in [docs/CONFIGURATION.md](docs/CONFIGURATION.md).
- Never commit credentials, firewall configuration files or real logs. Test fixtures must be synthetic.
- Report security problems privately, see [SECURITY.md](SECURITY.md).
