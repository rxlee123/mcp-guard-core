"""Local JSON-lines demonstration. Run after mcp-guard-core init-policy."""
import json
import sys

from mcp_guard_core import Policy, redact


def handle(policy, line):
    try:
        request = json.loads(line)
        if (not isinstance(request, dict) or request.keys() != {'tool', 'path'}
                or request['tool'] != 'read_note' or not isinstance(request['path'], str)):
            return {'error': 'invalid request'}
        file = policy.check(request['tool'], request['path'])
        if file is None:
            return {'error': 'missing file'}
        return {'text': redact(file.read_text(encoding='utf-8'))}
    except (OSError, ValueError, RecursionError):
        return {'error': 'request denied or unreadable'}


if __name__ == '__main__':
    policy = Policy.load()
    for line in sys.stdin:
        print(json.dumps(handle(policy, line)), flush=True)
