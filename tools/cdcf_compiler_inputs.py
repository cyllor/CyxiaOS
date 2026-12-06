"""Resolve rustc dep-info from the exact local libraries in Cargo's kernel build."""
import hashlib
import json
from pathlib import Path
import shlex


def require(ok, message):
    if not ok:
        raise ValueError('CDCF compiler inputs: ' + message)


def expected(build, configuration):
    packages = build['inputs']['packages']
    active = configuration['linux_ring_compat_compiled']
    files = {name: set(record['sources']) for name, record in packages.items()}
    if not active:
        files['cyxia-driver-virtio'].remove(build['inputs']['linux_compat']['implementation'])
        files['cyxia-contracts'].discard('crates/contracts/src/virtio/compat_catalog.rs')
    if not configuration.get('port_rust_rng_compiled', False):
        files['cyxia-driver-virtio'].remove(build['inputs']['port_rust_rng']['implementation'])
        files['cyxia-contracts'].discard('crates/contracts/src/virtio/port_catalog.rs')
    return {name: sorted(paths) for name, paths in files.items()}


def inputs_of_unit(root, dep_info):
    """rustc's first Make rule lists every opened source, including include!/#[path]."""
    lines = dep_info.read_text(encoding='utf-8').replace('\\\n', '').splitlines()
    require(bool(lines), 'empty rustc dep-info')
    target, sep, inputs = lines[0].partition(': ')
    require(sep and shlex.split(target) == [str(dep_info)] and inputs, 'wrong dep-info target')
    require(not any(line.startswith('# env-dep:') for line in lines), 'unregistered environment input')
    names = set()
    for token in shlex.split(inputs):
        path = root / token
        absolute = path.resolve(strict=True)
        require(absolute.is_relative_to(root) and absolute == path.absolute(),
                'external or indirect compiler input ' + token)
        names.add(absolute.relative_to(root).as_posix())
    return sorted(names)


def check_unit(root, dep_info, required, name):
    observed = inputs_of_unit(root, dep_info)
    require(observed == required, 'source closure differs for ' + name + ': ' +
            str(sorted(set(observed).symmetric_difference(required))))


def validate(messages_path, root, raw, build, configuration):
    """Public Cargo messages identify the linked kernel and exact rlib unit hashes."""
    root = Path(root).resolve(strict=True)
    libraries = {}
    kernel = None
    required = expected(build, configuration)
    with messages_path.open(encoding='utf-8') as messages:
        for line in messages:
            if not line.startswith('{'):
                continue
            msg = json.loads(line)
            if msg.get('reason') != 'compiler-artifact':
                continue
            target = msg['target']
            if target['name'] == 'cyxia-kernel' and 'bin' in target['kind']:
                require(kernel is None and Path(target['src_path']) == root / 'kernel/src/main.rs',
                        'ambiguous kernel unit')
                kernel = Path(msg['executable'])
            name = target['name'].replace('_', '-')
            if name not in required or target['kind'] != ['lib']:
                continue
            package = build['inputs']['packages'][name]
            require(Path(target['src_path']) == root / package['path'] / 'src/lib.rs',
                    'substituted Cargo library target ' + name)
            rlibs = [Path(path) for path in msg['filenames'] if path.endswith('.rlib')]
            require(len(rlibs) == 1 and name not in libraries, 'ambiguous or missing rlib ' + name)
            libraries[name] = rlibs[0], msg['features']

    require(kernel is not None and kernel.resolve(strict=True) == kernel and set(libraries) == set(required),
            'incomplete Cargo build messages')
    with kernel.open('rb') as linked:
        require(hashlib.file_digest(linked, 'sha256').digest() == hashlib.sha256(raw).digest(),
                'kernel artifact differs from Cargo output')
    for name, (rlib, features) in libraries.items():
        require(rlib.parent == kernel.parent / 'deps' and rlib.resolve(strict=True) == rlib
                and rlib.name.startswith('lib' + name.replace('-', '_') + '-'),
                'rlib outside selected kernel build ' + name)
        require(('linux-ring-compat' in features) == configuration['linux_ring_compat_compiled'],
                'Cargo capability differs from ELF ' + name)
        require(('port-rust-rng' in features) == configuration.get('port_rust_rng_compiled', False),
                'Cargo port capability differs from ELF ' + name)
        dep_info = rlib.with_name(rlib.stem.removeprefix('lib') + '.d')
        require(dep_info.resolve(strict=True) == dep_info, 'linked dep-info ' + name)
        check_unit(root, dep_info, required[name], name)
    return required
