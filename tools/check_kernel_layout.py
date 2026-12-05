#!/usr/bin/env python3
"""Check kernel ownership directories and literal source/linker references."""
import json
from pathlib import Path
import re

from build_sources import layout_moves, move_chain

ROOT = Path(__file__).resolve().parents[1]
LAYERS = {'arch', 'composition', 'platform', 'runtime', 'desktop', 'diagnostics', 'selftest'}
GUEST_RELEASE = 'target/aarch64-unknown-none/release/'
GENERATED_INPUTS = {
    'cyxia-local-echo': 'user/local-echo/Cargo.toml',
    'cyxia-echo-signer': 'user/local-echo/Cargo.toml',
    'cyxia-echo-ingress': 'user/local-echo/Cargo.toml',
    'cyxia-tls-packages.sig': 'tools/verify_v0199_sec_n.py',
    'cyxia-signer-capacity-verifier': 'tools/verify_v020_signer_capacity.py',
    'cyxia-signer-capacity-signer': 'tools/verify_v020_signer_capacity.py',
    'cyxia-signer-capacity-packages.sig': 'tools/verify_v020_signer_capacity.py',
}


def check(root=ROOT):
    root = Path(root).resolve(strict=True)
    source = root / 'kernel/src'
    errors = []
    generated = {}
    for path in source.iterdir():
        if path.is_file() and path.name != 'main.rs':
            errors.append('unowned root source: ' + str(path.relative_to(root)))
        elif path.is_dir() and path.name not in LAYERS:
            errors.append('unknown kernel layer: ' + path.name)
    files = sorted(source.rglob('*.rs'))
    for path in files:
        if path.is_symlink() or not path.resolve().is_relative_to(source):
            errors.append('linked/escaping source: ' + str(path))
            continue
        text = path.read_text()
        for attribute, kind, include in re.findall(
                r'#\[path\s*=\s*"([^"]+)"\]|(include(?:_str|_bytes)?)!\(\s*"([^"]+)"', text):
            literal = attribute or include
            target = (path.parent / literal).resolve()
            if target.is_relative_to(root):
                name = target.relative_to(root).as_posix()
                producer = (GENERATED_INPUTS.get(name.removeprefix(GUEST_RELEASE))
                            if kind == 'include_bytes' and name.startswith(GUEST_RELEASE) else None)
                if producer is not None:
                    if not (root / producer).is_file() or (target.exists() and not target.is_file()):
                        errors.append(str(path.relative_to(root)) + ': invalid generated input ' + name)
                    else:
                        generated[name] = {'producer': producer, 'present': target.is_file()}
                    continue
                if target.is_file():
                    continue
            errors.append(str(path.relative_to(root)) + ': missing/escaping ' + literal)
        for declaration in re.finditer(r'^(?:pub(?:\([^\n]+\))? )?mod (\w+);', text, re.M):
            child = path.parent / path.stem / (declaration[1] + '.rs')
            if not child.is_file():
                continue
            attributes = []
            for line in reversed(text[:declaration.start()].rstrip().splitlines()):
                if not line.startswith('#['):
                    break
                attributes.append(line)
            if not any('#[path' in line for line in attributes):
                errors.append(str(path.relative_to(root)) + ': implicit child path ' + declaration[1])
    for path in sorted((root / 'kernel/build').glob('*.rs')):
        for literal in re.findall(r'"(kernel/(?:src|linker)/[^"]+)"', path.read_text()):
            if not (root / literal).exists():
                errors.append(str(path.relative_to(root)) + ': missing build input ' + literal)
    moves = layout_moves(root)
    for old in moves:
        new = move_chain(moves, old)[-1]
        previous, replacement = root / old, root / new
        if (previous.exists() or previous.is_symlink() or not replacement.is_file()
                or replacement.is_symlink() or not replacement.resolve().is_relative_to(root)):
            errors.append('incomplete move: ' + old + ' -> ' + new)
    for arch in ('aarch64', 'x86_64'):
        if not (root / 'kernel/linker' / (arch + '.ld')).is_file():
            errors.append('missing linker script: ' + arch)
    if errors:
        raise ValueError('\n'.join(errors))
    return dict(status='PASS', rust_files=len(files), moves=len(moves), layers=sorted(LAYERS),
                generated_inputs=generated)


if __name__ == '__main__':
    print(json.dumps(check(), indent=2))
