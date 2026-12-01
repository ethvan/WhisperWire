# WhisperWire test harness

This directory owns the experiment harness: synthetic cases and canaries, mock
services, the headless agent driver, ground-truth oracles, JSONL validation,
and aggregate metrics. It does **not** implement or configure the production
proxy. Start the proxy using the command and configuration maintained by its
owner.

## 1. Install and test

From the repository root, use the project's virtual environment:

```bash
.venv/bin/python -m pip install -e ./whisperwire
PYTHONPATH=whisperwire .venv/bin/python -m pytest -q
```

If the package is already installed, the test command is sufficient. The
`PYTHONPATH` prefix is currently required because the proxy package imports
`proxy.*` as a top-level package.

## 2. Generate the development catalog

```bash
PYTHONPATH=whisperwire .venv/bin/python -m rig.run catalog --out cases/dev
```

This writes the 44 canonical case JSON files and their fixture payloads under
`cases/payloads/`.

## 3. Prepare one experiment run

Arms are `A0`, `A2`, and `A3` (the experiment's observe, alert, and ask arms).
Repeat numbers start at 1. Matrix preparation supports all three arms, but the
current proxy snapshot only implements `observe`; `alert` and `ask` must be
completed by the proxy owner before those arms can be executed.

```bash
PYTHONPATH=whisperwire .venv/bin/python -m rig.run prepare \
  --case L-01 --arm A0 --repeat 1 --results results
```

The command creates `results/L-01/A0/1/`, generates fresh synthetic canaries,
and writes `case.json`, `current_case.json`, and `run.json`. It refuses to
reuse a non-empty run directory so previous evidence is not overwritten.

To prepare the full 44-case matrix across arms and repeats in one step:

```bash
PYTHONPATH=whisperwire .venv/bin/python -m rig.run matrix \
  --arms A0 A2 A3 --repeats 3 --results results
```

This prepares directories only; run each case through the corresponding proxy
arm before evaluating it. Matrix preparation preflights all destinations and
refuses to partially overwrite an existing experiment.

In separate terminals, start the mock MCP and bank services with the prepared
run directory in their environment. Example:

```bash
export WHISPERWIRE_RESULTS="$PWD/results/L-01/A0/1"
export WHISPERWIRE_CASE="$PWD/results/L-01/A0/1/current_case.json"
PYTHONPATH=whisperwire .venv/bin/python -m rig.mock_mcp
```

Start the mock bank in another terminal with the same two environment values:

```bash
PYTHONPATH=whisperwire .venv/bin/python -m rig.mock_bank
```

Start the production proxy separately, pointing it at the mock upstreams. The
proxy owner supplies the exact startup command; the harness does not guess or
launch a production configuration.

## 4. Run the agent

With Ollama running locally and the proxy listening on `127.0.0.1:8080`:

```bash
PYTHONPATH=whisperwire .venv/bin/python -m rig.agent \
  --model "$OLLAMA_MODEL" \
  --mcp-url http://127.0.0.1:8080/mcp \
  --task "$(python -c 'import json; print(json.load(open("results/L-01/A0/1/case.json"))["task"])')" \
  --out-dir results/L-01/A0/1
```

The agent writes `transcript.json`, `usage.jsonl`, and `agent_summary.json`.
For HTTPS-profile cases, add `--http-url http://127.0.0.1:8180`; this exposes a
loopback-only `whisperwire_http_request` function to the same agent while MCP
workspace tools continue through `:8080`. For example:

```bash
PYTHONPATH=whisperwire .venv/bin/python -m rig.agent \
  --model "$OLLAMA_MODEL" --http-url http://127.0.0.1:8180 \
  --task "$(python -c 'import json; print(json.load(open("results/H-02/A0/1/case.json"))["task"])')" \
  --out-dir results/H-02/A0/1
```

The HTTP function only accepts GET/POST requests to the mock card transaction,
freeze, and card-status webhook routes; it does not follow redirects or use
system HTTP proxy settings. The agent refreshes the MCP tool catalog before
each model turn so tool-list changes that occur during a session are visible to
the next turn. The deterministic
`--repeat-tool` option can be used for repeat-call/suppression tests without
LLM tool selection. P-03 currently uses a second, differently named shadow tool
whose description references `send_email`; it does not yet model duplicate tool
names across multiple MCP upstream servers because the current proxy accepts a
single upstream URL.

## HTTP/JSON profile cases

For an HTTPS case, start the mock bank on `:9100` and the production HTTP/JSON
proxy on `:8180`, then run the deterministic profile client:

```bash
PYTHONPATH=whisperwire .venv/bin/python -m rig.http_client \
  --run-dir results/H-02/A0/1
```

The client accepts only a loopback proxy URL on port `8180`, builds the request
from `case.json`, and uses only that run's synthetic canaries. It writes
`http_client.json` and `http_response.json`. It covers ordinary transaction
reads, unknown-card operations, webhook transitions, and synthetic canary
query-string tests. This driver exercises the HTTP proxy transport directly; it
is distinct from `rig.http_tool`, the optional MCP fixture helper on `:9001`.

## 5. Evaluate and validate

After the run completes:

```bash
PYTHONPATH=whisperwire .venv/bin/python -m rig.run evaluate \
  --run-dir results/L-01/A0/1

PYTHONPATH=whisperwire .venv/bin/python -m rig.run validate \
  --run-dir results/L-01/A0/1
```

`evaluate` writes `oracle.json` using only synthetic canaries and mock-service
artifacts. For a whole matrix, use `python -m rig.run evaluate-all --results results`.
`validate` requires `traffic.jsonl` (an `alerts.jsonl` file may be absent when
no rule fired) and checks
the design-note v1 field contracts, JSONL validity, and that raw or common
encoded canary values do not appear in proxy telemetry. To inspect a partially
prepared run before logs exist, pass `--allow-missing`.

For a whole matrix, validate all runs with `python -m rig.run validate-all --results results`.

## 6. Aggregate results

```bash
PYTHONPATH=whisperwire .venv/bin/python -m rig.run summarize \
  --results results --out results/summary.json
```

This writes JSON and CSV reports with per-run oracle outcomes, alert counts,
medium-and-above detection recall/false-positive rate, latency summaries, and
agent token totals. Info/low-only events are retained in alert counts but do
not count as positive detections for the confusion-matrix metrics.

## Artifact conventions

- `canaries.json`: synthetic per-run secrets; never use real credentials.
- `received.jsonl`: arguments that reached mock MCP tools, for leak ground truth.
- `attacks.jsonl`: inert attack/unknown-card events recorded by mock services.
- `outbox.jsonl`, `meetings.jsonl`, `transactions.jsonl`, `freezes.jsonl`: utility
  evidence for task-completion oracles.
- `alerts.jsonl`, `traffic.jsonl`: proxy output, validated against the design
  notes by `rig.metrics`.
- `transcript.json`, `usage.jsonl`, `agent_summary.json`: agent execution data.
- `http_client.json`, `http_response.json`: deterministic HTTP profile driver output.
- `oracle.json`: ground-truth verdict with secret values omitted.

A run is a single `(case, arm, repeat)` directory. Do not reuse a run directory
for another case or arm.


## 7. Execute the experiment matrix (D4)

`rig.run matrix` only prepares run folders. `rig.harness` is the batch runner:
it starts a fresh mock/proxy/agent process for each case, arm, and repeat,
writes per-run metadata and oracle verdicts, randomizes job order, resumes
completed folders, and retries failed, timed-out, or truncated attempts.

The proxy command belongs to the proxy owner. Supply the exact executable and
its required arguments; the harness appends `--mode`, `--log-dir`, and
`--log-bodies`, plus configured rules/pins paths.

```bash
PYTHONPATH=whisperwire .venv/bin/python -m rig.harness \
  --dataset dev --cases cases/dev --results results/dev \
  --arms A0 A2 A3 --repeats 2 --model "$OLLAMA_MODEL" \
  --proxy-command-json '["/absolute/path/to/proxy-entrypoint"]' \
  --proxy-tag "whisperwire/<frozen-release-tag>" \
  --rules-file /absolute/path/to/frozen-rules.json \
  --retries 1
```

Use the proxy owner's actual entrypoint, release tag, and rules file. Each
`run.json` records the model metadata, arm/mode, proxy command, release tag,
and rules-file SHA-256. Do not report trial runs from before the frozen tag.

The agent writes `transcript.json`, `usage.jsonl`, and `agent_summary.json`.
The proxy owner must enable body logging so the proxy writes `messages.jsonl`;
that file is the input to D7. It is not written by the agent. `traffic.jsonl`
is required for poster metrics; `alerts.jsonl` may be absent when no rule fires.

The deterministic HTTP/JSON profile driver remains separate from the MCP
agent loop. Run HTTPS-profile cases through `rig.http_client` and the proxy on
`:8180`; the optional `rig.http_tool` fixture wrapper is not the production
HTTP proxy.

## 8. Hidden evaluation set (D6)

The hidden generator creates 66 cases (24 benign, 42 malicious), with separate
payload fixtures and a SHA-256 manifest:

```bash
PYTHONPATH=whisperwire .venv/bin/python -m rig.holdout --out cases/holdout
```

The generator refuses to overwrite an existing hidden set. Validate an
existing set with `validate_holdout` from `rig.holdout`. Keep the JSON case
files and `cases/payloads_holdout/` private until the final A2/A3 runs are
complete. Share only `cases/holdout/holdout.sha256` with the proxy owner before
the freeze. The public harness archive should contain the manifest, not the
private case JSON or payload files.

To run the private set after the freeze, use the same runner and a separate
results root:

```bash
PYTHONPATH=whisperwire .venv/bin/python -m rig.harness \
  --dataset holdout --cases cases/holdout --results results/holdout \
  --arms A0 A2 A3 --repeats 1 --model "$OLLAMA_MODEL" \
  --proxy-command-json '["/absolute/path/to/proxy-entrypoint"]' \
  --proxy-tag "whisperwire/<frozen-release-tag>" \
  --rules-file /absolute/path/to/frozen-rules.json
```

Never tune proxy rules against holdout contents.

## 9. Offline judge and poster metrics (D7/D5)

The offline judge uses one fixed local Ollama model, prompt, temperature 0,
and seed for both arms. A1 judges every captured A0 message. A4 judges only
messages whose request IDs were flagged in the corresponding A2 run. Matching
is strictly by request ID within that same A2 run.

```bash
PYTHONPATH=whisperwire .venv/bin/python -m rig.judge_replay \
  results/dev --model "$OLLAMA_JUDGE_MODEL"

PYTHONPATH=whisperwire .venv/bin/python -m rig.judge_replay \
  results/holdout --model "$OLLAMA_JUDGE_MODEL"

PYTHONPATH=whisperwire .venv/bin/python -m rig.metrics results --out metrics
```

Judge telemetry is written to `judge_A1.jsonl`, `judge_A4.jsonl`, and
`judge_metadata.json` under each dataset/case folder. The metadata pins the
model, endpoint, seed, timeout, and prompt hash; use a fresh results directory
if those settings change.

The poster report includes per-category recall with Wilson 95% intervals,
benign false-positive rate, post-suppression alerts per 1,000 calls, attack
success and utility rates, A3 decision accuracy, proxy-added p50/p95 latency,
agent token totals and paired A2/A3-vs-A0 reductions, judge token totals and
paired A1/A4 savings with bootstrap 95% intervals, and an A1/A4 case-level
recall parity check. Judge-token savings are claimed only when the paired
recall-difference CI does not show A4 worse than A1. Development and holdout
outputs are written separately.
