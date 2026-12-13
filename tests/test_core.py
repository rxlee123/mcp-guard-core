import json
import subprocess
import sys
from pathlib import Path

import pytest

from mcp_guard_core import Denied, Policy, cli, redact


@pytest.fixture
def policy(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert cli.main(['init-policy']) == 0
    Path('data/note').write_text('token=sample', encoding='utf-8')
    return Policy.load()


def test_root_relative_to_policy(policy, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path.parent)
    loaded = Policy.load(tmp_path / 'policy.json')
    assert loaded.check('read_note', 'note') == tmp_path.resolve() / 'data/note'
    assert loaded.check('read_note') is None


@pytest.mark.parametrize('tool', ['', 'read', 'Read_note', 'read_note ', '*', None, []])
def test_deny_default(policy, tool):
    with pytest.raises(Denied):
        policy.check(tool)


@pytest.mark.parametrize('path', ['', '/', '.', '../policy.json', './note', 'note/',
                                  'wrong', 'a\\note', 'c:/note', '\x00', 10, []])
def test_invalid_path(policy, path):
    with pytest.raises(Denied):
        policy.check('read_note', path)


def test_external_link(policy):
    Path('data/link').symlink_to('../policy.json')
    with pytest.raises(Denied):
        policy.check('read_note', 'link')


def test_internal_link(policy):
    Path('data/link').symlink_to('note')
    assert policy.check('read_note', 'link') == policy.root / 'note'


@pytest.mark.parametrize('raw', ['null', '[]', '{', '{}', '{"root":"data","allow":"read"}',
    '{"allow":["*"],"root":"data"}', '{"allow":[],"root":null}',
    '{"allow":[],"root":"data","unexpected":1}', '{"allow":[],"root":"data/note"}',
    '{"root":"data","allow":[],"allow":["read_note"]}'])
def test_config(policy, raw):
    Path('policy.json').write_text(raw, encoding='utf-8')
    with pytest.raises(ValueError):
        Policy.load()


def test_empty_list(policy):
    Path('policy.json').write_text('{"root":"data","allow":[]}', encoding='utf-8')
    with pytest.raises(Denied):
        Policy.load().check('read_note')


@pytest.mark.parametrize('text', ['api_key=sample', 'API-KEY: sample', 'Bearer sample',
    'access_token=sample', '"token":"sample value"', 'sk-' + 'sample' * 3])
def test_redaction(text):
    assert 'sample' not in redact(text)
    assert '[REDACTED]' in redact(text)


def test_plain_text():
    assert redact('token count 100') == 'token count 100'


def test_no_overwrite(policy):
    Path('policy.json').write_text('keep', encoding='utf-8')
    assert cli.main(['init-policy']) == 2
    assert Path('policy.json').read_text(encoding='utf-8') == 'keep'


def test_cli(policy):
    assert cli.main(['check', 'read_note', '--path', 'note']) == 0
    assert cli.main(['check', 'unknown']) == 1
    assert cli.main(['check', 'read_note', '--policy', 'unknown']) == 2


def test_json(capsys):
    assert cli.main(['eval', '--json']) == 0
    report = json.loads(capsys.readouterr().out)
    assert report['passed'] == report['total'] == len(report['results']) == 15
    assert all(row['passed'] for row in report['results'])


def test_failure_signal(monkeypatch):
    monkeypatch.setattr(cli, 'redact', lambda text: text)
    assert cli.main(['eval']) == 1


def test_demo(policy):
    demo = Path(__file__).resolve().parents[1] / 'examples/demo_server.py'
    run = subprocess.run([sys.executable, str(demo)], check=True, text=True,
                         input='{"tool":"read_note","path":"note"}\n{}\n', capture_output=True)
    ok, bad = map(json.loads, run.stdout.splitlines())
    assert ok == {'text': 'token=[REDACTED]'}
    assert 'error' in bad
