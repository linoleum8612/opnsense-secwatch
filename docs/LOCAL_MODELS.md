# Choosing and switching models

SecWatch only ever asks Lemonade for two aliases, `opnsense-fast` and `opnsense-deep`. Which models sit behind them is a Lemonade setting, so you can run on local hardware, route to a cloud endpoint, or mix the two, and change your mind later without touching SecWatch or restarting it.

## Point the aliases at your models

Choose names from `lemonade list` (what appears depends on your hardware and Lemonade's configuration):

```bash
scripts/set-aliases.sh --fast <fast-model> --deep <deep-model>
```

Add `--pull` to download models that aren't present yet, `--api-key <key>` if the Lemonade service has a key, and `--base-url <url>` for a remote Lemonade Server. The script creates the aliases, confirms Lemonade resolves them, and makes one small JSON request to each.

The equivalent Lemonade commands:

```bash
lemonade pull <model>
lemonade alias add opnsense-fast <fast-model>
lemonade alias add opnsense-deep <deep-model>
```

To route an alias to a cloud endpoint instead, configure the endpoint in Lemonade (see its [cloud configuration docs](https://lemonade-server.ai/docs/guide/configuration/cloud/)) and alias the model it exposes.

## What to look for in a model

- **Fast tier:** a small instruct model that follows a JSON schema reliably. It runs at `temperature=0` and returns a strict JSON object for every flagged event.
- **Deep tier:** a larger model for incident analysis and configuration review. These prompts contain a summarized configuration or a window digest plus history, so choose a context window of at least 8k tokens.
- **JSON reliability matters more than size.** Press **Test models** on **Settings → Connection check**, then run a real audit or wait for a window, and look for incidents with severity `unknown`: those mean a response could not be parsed.

## Check the result

1. **Settings → Lemonade telemetry** lists both aliases with their targets. Local models show recipe `local`; cloud-routed ones show `cloud`.
2. For local models, Lemonade's `/stats` reports tokens per second. Cloud-routed models report none, so SecWatch shows its own measured latency and token counts next to it.

## If the backend rejects `reasoning_effort`

SecWatch sends `reasoning_effort=low` by default because it sharply cuts the hidden reasoning tokens of cloud reasoning models. If your backend answers HTTP 400, SecWatch retries once without it and stops sending it. To leave it out from the start, set both of these to empty in `.env`:

```ini
FAST_REASONING_EFFORT=
DEEP_REASONING_EFFORT=
```
