import argparse
import json
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

from . import Denied, Policy, redact

STARTER = '{"allow": ["read_note"], "root": "data"}\n'


def evaluate():
    results = []

    def record(name, expected, observed):
        results.append(dict(name=name, expected=expected, observed=observed,
                            passed=expected == observed))

    with TemporaryDirectory() as tmp:
        base = Path(tmp)
        config = base / 'policy.json'
        config.write_text(STARTER, encoding='utf-8')
        root = base / 'data'
        root.mkdir()
        note = root / 'note.txt'
        note.touch()
        policy = Policy.load(config)
        for name, tool, path, expected in [
            ('exact name', 'read_note', None, 'allow'),
            ('unknown', 'write', None, 'deny'),
            ('case mismatch', 'READ_NOTE', None, 'deny'),
            ('prefix', 'read', None, 'deny'),
            ('empty name', '', None, 'deny'),
            ('file', 'read_note', 'note.txt', 'allow'),
            ('parent', 'read_note', '../policy.json', 'deny'),
            ('absolute', 'read_note', str(note.absolute()), 'deny'),
            ('empty path', 'read_note', '', 'deny'),
            ('missing', 'read_note', 'absent', 'deny'),
            ('noncanonical', 'read_note', './note.txt', 'deny'),
        ]:
            try:
                policy.check(tool, path)
                observed = 'allow'
            except Denied:
                observed = 'deny'
            record(name, expected, observed)
        for name, text, expected in [
            ('key field', 'api_key=sample', 'api_key=[REDACTED]'),
            ('token field', 'token: sample', 'token: [REDACTED]'),
            ('authorization', 'Bearer sample', 'Bearer [REDACTED]'),
            ('ordinary text', 'hello', 'hello'),
        ]:
            record(name, expected, redact(text))
    return results


def main(argv=None):
    parser = argparse.ArgumentParser(prog='mcp-guard-core')
    commands = parser.add_subparsers(dest='command', required=True)
    init = commands.add_parser('init-policy', help='create policy.json and data/ without overwriting')
    check = commands.add_parser('check', help='check a tool name and optionally an existing file')
    for command in (init, check):
        command.add_argument('--policy', type=Path, default=Path('policy.json'))
    check.add_argument('tool')
    check.add_argument('--path')
    suite = commands.add_parser('eval', help='run offline self-checks against temporary fixtures')
    suite.add_argument('--json', action='store_true')
    args = parser.parse_args(argv)
    try:
        if args.command == 'init-policy':
            directory = args.policy.parent / 'data'
            if directory.is_symlink():
                raise ValueError('unexpected link')
            directory.mkdir(exist_ok=True)
            with args.policy.open('x', encoding='utf-8') as stream:
                stream.write(STARTER)
            print('Created starter policy for read_note (root: data/)')
        elif args.command == 'check':
            Policy.load(args.policy).check(args.tool, args.path)
            print('ALLOW')
        else:
            results = evaluate()
            passed = sum(row['passed'] for row in results)
            total = len(results)
            if args.json:
                print(json.dumps(dict(passed=passed, total=total, results=results)))
            else:
                for row in results:
                    if not row['passed']:
                        print('FAIL', row['name'])
                print(f'{passed}/{total} vectors passed')
            return int(passed != total)
    except Denied as exc:
        print(f'DENY: {exc}')
        return 1
    except (OSError, ValueError, RuntimeError):
        print('Error: check policy, directories and file permissions.', file=sys.stderr)
        return 2
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
