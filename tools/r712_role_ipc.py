"""Signed nonblocking IPC between two roles. Disposable public test fixtures only."""
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile

PROBE = Path(__file__).resolve().parent / 'fixtures/r712_role_ipc.rs'


def compile_roles(rt, folder):
    from package_v020_role_services import ROLES
    folder.mkdir()
    root = rt.ROOT / 'user/v0199-control'
    for role in ROLES:
        source = PROBE if role in (6, 7) else root / 'main.rs'
        flags = ('-pie', '--no-dynamic-linker', '-Bsymbolic', '--no-undefined', '--build-id=none',
                 '-zmax-page-size=4096', '-zcommon-page-size=4096', '-T' + str(root / 'linker.ld'))
        cmd = [shutil.which('rustc'), source, '--edition=2024', '--target', rt.TARGET,
               '--cfg', f'control_role="{role}"', '-Copt-level=2', '-Cpanic=abort',
               '-Crelocation-model=pic', '-Cstrip=debuginfo', '-Coverflow-checks=yes',
               *['-Clink-arg=' + f for f in flags], '-o', folder / f'v0199-role-{role}.elf']
        subprocess.run(cmd, check=True, timeout=90)


def grant(rt, fixture, message):
    from package_v020_role_services import prepare
    from test_v020_signed_scratch_vector import sign_scratch_fixture
    from verify_ed25519 import signature
    catalog = fixture / 'catalog'
    rt.require((catalog / 'offline-ed25519-pubkey.bin').read_bytes() == rt.PUBLIC_KEY,
               'IPC fixture requires public test key')
    wire, data = prepare(message.read_bytes(), [], [], ['6:7'])
    with tempfile.TemporaryDirectory() as tmp:
        sig = sign_scratch_fixture(Path(tmp), data)
    signature(rt.PUBLIC_KEY, data, sig)
    for name, content in (('role-services.bin', wire), ('role-services.sig', sig)):
        with (catalog / name).open('xb') as stream:
            stream.write(content)


def read(qmp, image, out):
    from check_elf import symbol
    from verify_v020_role_recovery import ROLE_BYTES, PROBE_OFFSET
    backing = symbol(image, 'V020_SIGNED_ROLE_BACKING')
    if backing['size'] != 8 * ROLE_BYTES:
        raise ValueError('invalid signed role extent')
    probes = []
    for i in range(2):
        saved = out / f'ipc-{i}.bin'
        pa = backing['pa'] + i * ROLE_BYTES + PROBE_OFFSET
        qmp.execute('pmemsave', {'val': pa, 'size': 32, 'filename': str(saved)})
        probes.append(struct.unpack('<QQqQ', saved.read_bytes()))
    return probes


EXCHANGES = 8


def finished(probes):
    """A live hint only. Always stop on a terminal error for diagnostics."""
    return (any(p[2] not in (0, -13) for p in probes)
            or all(p[1] >= EXCHANGES for p in probes))


def validate(probes, handoff):
    sender, receiver = probes
    # Each side parks after its eighth success. No partial prefix or live
    # estimate can qualify, and a later syscall cannot hide an earlier fault.
    if not (sender == (6, EXCHANGES, 0, EXCHANGES)
            and receiver == (7, EXCHANGES, 0, 6)
            and 0 < sum(handoff['payload_sends']) <= EXCHANGES
            and all(p <= n for p, n in zip(handoff['payload_sends'], handoff['ipc_successes']))):
        raise ValueError('missing signed worker IPC or receiver acknowledgement')
    return dict(sent=sender[1], acknowledged=receiver[1], last_send=sender[2], last_recv=receiver[2])
