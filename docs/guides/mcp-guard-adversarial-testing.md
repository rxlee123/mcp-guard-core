# Testing an MCP read tool before it opens a file

A tool registry can tell you that `read_note` exists. Can it tell you whether this caller should see the contents of `welcome.txt`? I split that decision into three checks. The host authenticates the caller and selects a read-only directory for them. The handler checks the tool name and the requested file. A final test checks what actually reaches the response.

We maintain [MCP Guard Core](https://github.com/rxlee123/mcp-guard-core). This walkthrough uses only the MIT package and synthetic text. Start in a fresh checkout with Python 3.10+ and a POSIX shell.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install '.[test]'
mcp-guard-core init-policy
printf 'Hello, token=sample\n' > data/welcome.txt
mcp-guard-core check read_note --path welcome.txt
```

`ALLOW` means the check succeeded. Nothing has been dispatched. The generated `policy.json` allows `read_note` and resolves the root `data` relative to the policy file. Keep that file under operator control. Without `--path` the command checks only the name, so a successful name check alone says nothing about a file.

## Make a denial an assertion

A test for an unlisted operation should fail if someone adds it to the allowlist. It should also fail if the policy becomes unreadable. Checking for just any nonzero status conflates these outcomes.

```sh
status=0
mcp-guard-core check delete_note || status=$?
test "$status" -eq 1
```

Status 1 here means denied. Status 2 signals a configuration, usage or execution error. The command never calls `delete_note`. This makes the check suitable for a fixture containing only a single disposable note.

## Check the value the handler sends back

Use the canonical path returned by the policy. Preserve the distinction between a name-only decision and a validated file. Run this in the same checkout.

```sh
python - <<'PY'
from mcp_guard_core import Policy, Denied, redact
policy = Policy.load('policy.json')

def read_note(name):
    checked = policy.check('read_note', name)
    if checked is None:
        raise Denied('file required')
    return redact(checked.read_text(encoding='utf-8'))

assert read_note('welcome.txt') == 'Hello, token=[REDACTED]\n'
PY
printf '%s\n' '{"tool":"read_note","path":"welcome.txt"}' | python examples/demo_server.py
```

The demo emits `{"text": "Hello, token=[REDACTED]\n"}`. It uses one JSON object per line over stdin. Your MCP transport still needs its own integration test. At that boundary, map denials and file errors to safe responses and keep raw contents out of logs. Masking is pattern based. It can miss sensitive values and alter ordinary text. Keep secrets out of the input directory in the first place.

## Give each passing number a scope

```sh
mcp-guard-core eval
mcp-guard-core eval --json > report.json
python -m pytest -q
```

We observed **15/15 free self-checks** and **45 passing package tests** on Python 3.14.4. The self-checks use temporary fixtures. They never load the policy you just created or contact your server. The package tests exercise the implementation. Adding those counts together would overstate coverage.

For a real deployment, keep the denial and response assertions above alongside the bundled checks. Run them against a disposable copy of the deployed policy with a dedicated fixture root. Then test the host’s caller-to-directory mapping separately. A file can be inside the configured root and still belong to the wrong caller. Keep the filesystem stable between validation and reading. Path validation alone cannot prevent a concurrent filesystem change.

**Disclosure.** We maintain this free MIT project and sell the [MCP Guard & Eval Pro Kit](https://rxlee3.gumroad.com/l/qbytca) and the [$39 Complete 5-in-1 Suite Bundle](https://rxlee3.gumroad.com/l/qklfjg). The examples require no purchase. [Compare editions](https://rxlee123.github.io/). Written with AI assistance.
