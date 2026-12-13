"""Local checks for tool dispatch and read-only file access."""

import json
import re
from dataclasses import dataclass
from pathlib import Path


class Denied(ValueError):
    """A call did not meet policy."""


def _unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError('duplicate policy key')
    return result


@dataclass(frozen=True)
class Policy:
    allowed: frozenset[str]
    root: Path

    @classmethod
    def load(cls, filename: str | Path = 'policy.json') -> 'Policy':
        file = Path(filename).resolve(strict=True)
        data = json.loads(file.read_text(encoding='utf-8'), object_pairs_hook=_unique)
        if not isinstance(data, dict) or data.keys() != {'allow', 'root'}:
            raise ValueError('expected allow and root')
        names, root = data['allow'], data['root']
        if not isinstance(names, list) or not all(
            isinstance(name, str) and re.fullmatch(r'[A-Za-z0-9_.-]{1,128}', name)
            for name in names
        ):
            raise ValueError('invalid allowlist')
        if not isinstance(root, str) or not root.strip():
            raise ValueError('invalid root')
        directory = (file.parent / root).resolve(strict=True)
        if not directory.is_dir():
            raise ValueError('root must be a directory')
        return cls(frozenset(names), directory)

    def check(self, tool: str, path: str | None = None) -> Path | None:
        """Return a canonical file for a supplied path, or None for name-only checks."""
        if not isinstance(tool, str) or tool not in self.allowed:
            raise Denied('tool denied')
        if path is None:
            return None
        if not isinstance(path, str) or '\\' in path or ':' in path:
            raise Denied('path denied')
        if any(part in ('', '.', '..') for part in path.split('/')):
            raise Denied('path denied')
        try:
            target = (self.root / path).resolve(strict=True)
            if target.is_relative_to(self.root) and target.is_file():
                return target
        except (OSError, RuntimeError, ValueError):
            pass
        raise Denied('path denied')


_FIELD = re.compile(
    r'''(\b(?:api[_-]?key|(?:access[_-]?)?token)\b["']?\s*[:=]\s*)'''
    r'''(?:"[^"\n]*"|'[^'\n]*'|[^\s,;&]+)''', re.I
)
_BEARER = re.compile(r'(\bbearer[ \t]+)[^\s,;"\']+', re.I)
_KEY = re.compile(r'\bsk-[A-Za-z0-9_-]{12,}')


def redact(text: str) -> str:
    """Mask common credential patterns for text display only."""
    text = _BEARER.sub(r'\1[REDACTED]', text)
    text = _FIELD.sub(r'\1[REDACTED]', text)
    return _KEY.sub('[REDACTED]', text)
