# MCP Guard Core

Check a tool name and read a file from a trusted directory before dispatching a Python MCP tool. Mask common API keys and tokens in text before returning it. **Python 3.10+ · MIT · zero runtime dependencies.**

## Try it locally

From a checkout of this repository, in a fresh directory with no existing `data/` folder, run these commands in a POSIX shell.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install .
mcp-guard-core init-policy
printf 'Hello, token=sample\n' > data/welcome.txt
mcp-guard-core check read_note --path welcome.txt  # ALLOW
printf '%s\n' '{"tool":"read_note","path":"welcome.txt"}' | python examples/demo_server.py
# {"text": "Hello, token=[REDACTED]\n"}
mcp-guard-core eval                 # 15/15 vectors passed
mcp-guard-core eval --json > report.json
```

Try `mcp-guard-core check delete_note` for a denial. Exit status **0** means success, **1** means denied or a self-check mismatch, and **2** means a usage, policy or execution error. `check` never calls a tool. Without `--path` it only checks the name.

`init-policy` creates `data/` and writes `policy.json` exclusively. An existing data directory is reused, so check its contents first. Both `check` and `init-policy` accept `--policy FILE`.

```json
{"allow": ["read_note"], "root": "data"}
```

Names are exact and case-sensitive (1–128 ASCII letters, digits, dots, underscores or hyphens). `[]` denies every tool. Both fields are required. A relative root resolves from the policy file's directory. Use a trusted policy and a dedicated, read-only directory containing only material this caller may read.

## Wire it into your handler

```python
from mcp_guard_core import Denied, Policy, redact

policy = Policy.load("policy.json")

def read_note(path: str) -> str:
    file = policy.check("read_note", path)
    if file is None:
        raise Denied("file required")
    return redact(file.read_text(encoding="utf-8"))
```

Handle `Denied` and file errors at the host boundary. Use the returned canonical path. Only existing regular files inside the root pass. Supply a relative path with `/` separators, without empty segments, `.` or `..`, backslashes or colons. Validate every path argument separately. The demo accepts one JSON object per line on stdin and illustrates a local handler. It doesn't implement MCP transport.

## What the checks cover

`eval` exercises the bundled logic against temporary local fixtures, including allowed calls, rejections and masking. It never contacts a server or loads your application policy. A passing report covers those 15 cases only. Add your own integration tests. To run the package tests, install `python -m pip install '.[test]'` and run `python -m pytest -q`. The [Actions workflow](.github/workflows/mcp-guard-core.yml) assumes this repository layout and uploads the JSON result.

Keep the filesystem stable between validation and use. Path checks cannot prevent concurrent symlink changes or provide OS isolation. Text masking recognizes common API key and token assignments, bearer values and some `sk-` strings. It can miss credentials, mask ordinary text or break structured formatting. Keep sensitive data out of logs. The host supplies authentication, authorization per caller, request and file size limits, transport and isolation. No security certification or comprehensive protection is implied.

## Free Core vs. MCP Guard & Eval Pro Kit

| Capability | Free Core | [$15 Pro Kit](https://rxlee3.gumroad.com/l/qbytca) |
|---|---|---|
| Python and license | 3.10+, MIT | 3.10+, MIT |
| Tool policy | JSON allowlist | JSON, optional YAML, schemas, tiers, approval callbacks |
| Paths and redaction | Existing file checks, basic text masking | Path checks, broader credential and structured field masking |
| Offline evaluation | 15 built-in cases | 71 adversarial vectors plus custom registry suites |
| Reports | Terminal and JSON | Terminal, JSON and standalone HTML executive scorecard |
| SSRF/IP guards | — | Host allowlists and DNS/IP preflight checks |
| Injection and shell heuristics | — | Configurable warning or blocking |
| Atomic rate and budget limiter | — | Thread-safe, process-local reservations |
| Hash-chained audit logs | — | Redacted SHA-256 JSONL chains |
| Integration | Python API and JSON-lines demo | Sync/async decorator and local JSON-RPC registry adapter |
| Delivery | GitHub Actions CI | Docker and CI templates, security playbook |

[Get the Pro Kit for $15 once](https://rxlee3.gumroad.com/l/qbytca) if you need custom registry evaluation or a shareable HTML report. The download includes editable source, examples, tests and documentation. Pro is a separate package with its own policy format. Neither edition requires a subscription. See the [MIT license](LICENSE).

## Engineering Guide

[Test an MCP read policy and response masking](docs/guides/mcp-guard-adversarial-testing.md)

## Try it without installing anything

Try the same checks in your browser with the free [MCP Tool-Schema Contract Linter](https://rxlee123.github.io/tools/mcp-schema-linter.html) page — no install, no upload, no account. It loads a local fixture you can edit and copies a ready-to-paste CI gate when you are done.

For policy decisions, use the free interactive [MCP Guard Policy Simulator](https://rxlee123.github.io/tools/mcp-guard-policy-simulator.html) — no install, upload, or account required.

For a broader review of server controls, use the [MCP Server Security & Threat-Model Readiness Auditor](https://rxlee123.github.io/tools/mcp-security-auditor.html).

Check local tool descriptions with the [prompt injection and MCP tool poisoning smoke test](https://gist.github.com/rxlee123/c5d8839dae4f93d50e09e2a28606ee0e).

Model the cost of repeated calls to an allowed tool in the [Agent Tool-Loop Budget Guard](https://rxlee123.github.io/tools/agent-tool-loop-budget-guard.html).

Set spending limits for agent loops with [agent_loop_budget_guard.py](https://gist.github.com/rxlee123/fda7178725326624666e65be56c3cc01).

## Run it as an MCP server

The packaged stdio server [`mcp-guard-mcp-server`](https://github.com/rxlee123/mcp-guard-mcp-server) is published in the [Official MCP Registry](https://registry.modelcontextprotocol.io/) as `io.github.rxlee123/mcp-guard-mcp-server` and to GitHub Container Registry, so any MCP client can start it with:

```sh
docker run -i --rm ghcr.io/rxlee123/mcp-guard-mcp-server:1.0.2
```

Point Claude Desktop, Cursor or another MCP client at that command, or copy the `mcpServers` snippet from the [servers section](https://rxlee123.github.io/#servers) of the storefront. Free tool coverage is the same as this core; the Pro kit adds the reporting layer.

## Related tools

Other MIT cores:

- [agent-eval-core](https://github.com/rxlee123/agent-eval-core)
- [llm-cost-core](https://github.com/rxlee123/llm-cost-core)
- [mcp-server-starter-core](https://github.com/rxlee123/mcp-server-starter-core)
- [rag-eval-core](https://github.com/rxlee123/rag-eval-core)

[Compare all five kits](https://rxlee123.github.io/) or [buy the Complete 5-in-1 Suite Bundle for $39](https://rxlee3.gumroad.com/l/qklfjg).

The [7-in-1 All-Access Suite ($49)](https://rxlee3.gumroad.com/l/memccg) adds AgentTrace and PromptDiff. Save $80 compared with buying all seven kits separately.

[Free browser tool](https://rxlee123.github.io/tools/mcp-schema-linter.html) · [All free tools](https://rxlee123.github.io/tools/) · [Fixed-scope RannyX Engineering Studio services](https://rxlee123.github.io/#services)
