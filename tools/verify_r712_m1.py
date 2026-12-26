#!/usr/bin/env python3
"""R7.12 signed M1, with optional role handoff and full-roster IPC checks."""
import argparse
import base64
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import time

try:
    from . import verify_v0303_realtime_default as rt
except ImportError:
    import verify_v0303_realtime_default as rt

CASE = 'm1-cpu-off'
MODEL = rt.ROOT / 'ports/control-service/core-head.bin'
PROGRAM = rt.ROOT / 'tools/fixtures/r712_m1.rs'
MAGIC = int.from_bytes(b'CYXM1CPU', 'little')
WIRE = struct.Struct('<16Q')
require = rt.require


def expected(raw):
    """Independent integer reference for three frozen feature vectors."""
    magic, *weights = struct.unpack('<8s22h', raw)
    require(magic == b'CYXMDL01', 'wrong model')
    result = []
    for pressure in (12000, 32767, 0):
        scores = []
        for i in (0, 5, 10):
            total = 32767 * weights[i] + pressure * (weights[i + 1] + weights[i + 2])
            q = (1 if total >= 0 else -1) * (abs(total) // 4096)
            scores.append(min(32767, max(-32768, q)))
        label = scores.index(max(scores))
        result.append(int.from_bytes(struct.pack('<hhhH', *scores, label), 'little'))
    return result


def probe(raw, slot):
    require(len(raw) == WIRE.size and slot in ('0', '1', '2', '3'), 'unknown slot or extent')
    magic, phase, start, end, wake, a, b, c, tid, generation, code, va, resource, count, err, done = WIRE.unpack(raw)
    require(magic == MAGIC and phase == 6 and not err and count == 3, f'incomplete root {slot}, errno={err:#x}')
    require(0 < start < end <= wake - 2_000_000 and wake <= done < 2**63, 'clock or wake mismatch')
    require([a, b, c] == expected(MODEL.read_bytes()), 'logit or prediction mismatch')
    predictions = [x >> 48 for x in (a, b, c)]
    if slot == '2':
        require(tid > 0 and generation > 0 and code == sum(x << (2*i) for i, x in enumerate(predictions)),
                'child did not return the expected classification')
        require(va > 0 and va % 4096 == 0 and resource == 1, 'anonymous mapping incomplete')
    elif slot == '3':
        require(not any((tid, generation, code, va)) and resource == 44, 'incomplete FILE weights')
    else:
        require(not any((tid, generation, code, va, resource)), 'unexpected grants')
    return dict(start_ns=start, inference_end_ns=end, resumed_ns=wake, done_ns=done, correct=True,
                predictions=predictions, logits=[list(struct.unpack('<hhh', x.to_bytes(8, 'little')[:6]))
                                                for x in (a, b, c)],
                child_tid=tid or None, child_generation=generation or None, child_exit=code if tid else None,
                unmapped_pages=resource if slot == '2' else 0, file_bytes=resource if slot == '3' else 0)


def workload():
    """Freeze the classifier and the exact feature bytes consumed per batch."""
    model = MODEL.read_bytes()
    training = json.loads(MODEL.with_name('training.json').read_text())
    require(training['model_sha256'] == sha256(model).hexdigest(), 'unregistered classifier')
    features = bytearray()
    for pressure in (12000, 32767, 0):
        values = [pressure, pressure] + [0] * 62
        for index in range(4):
            values[8 + 7*index] = 32767
            values[9 + 7*index] = 32767 if index < 2 else 0
        features.extend(struct.pack('<64h', *values))
    files = [PROGRAM, PROGRAM.with_name('r712_m1_file.rs'), MODEL, MODEL.with_name('training.json'),
             rt.ROOT/'crates/control-model/src/model.rs', rt.ROOT/'crates/control-model/src/abi.rs',
             rt.ROOT/'user/v0199-control/file_owner_read_fixture.rs']
    return dict(abi='ABI3', adaptation='SOURCE_PORT', architecture=rt.TARGET,
                reference_packed=expected(model), rule='exact Q15 logits and argmax, first maximum wins',
                input_schema='3 x 64 little-endian signed Q15, online=15 control=3 protected=0',
                input_sha256=sha256(features).hexdigest(), training=training['training_data'],
                sources={str(f.relative_to(rt.ROOT)): rt.digest(f) for f in files})


def compile_business(rustc, output, case):
    from v020_task_vm_fixture import LINKER
    output.mkdir()
    script, elf = output / 'business.ld', output / 'business-package.elf'
    script.write_text(LINKER.replace('*(.text)', 'KEEP(*(.text.entry)) *(.text .text.*) *(.rodata .rodata.*)'))
    command = [str(rustc), str(PROGRAM), '--edition=2024', '--target', rt.TARGET, '-Copt-level=2',
               '-Cpanic=abort', '-Crelocation-model=pic', '-Clto', '-Clink-arg=-pie',
               '-Clink-arg=-zmax-page-size=4096', '-Clink-arg=-T' + str(script), '-o', str(elf)]
    subprocess.run(command, check=True, timeout=90)
    raw = elf.read_bytes()
    image = rt.decode_elf(raw)
    require((image['kind'], image['machine'], image['entry']) == (3, 183, 4096)
            and len(image['segments']) == 1, 'invalid static PIE')
    segment = image['segments'][0]
    require((segment['type'], segment['flags'], segment['align']) == (1, 5, 4096)
            and segment['va'] + segment['mem'] <= 65536 and MODEL.read_bytes() in raw,
            'invalid signed image layout or missing model')
    return raw, dict(commands=[command], model_sha256=rt.digest(MODEL), package_sha256=rt.digest(elf),
                     source_sha256=rt.digest(PROGRAM), file_client_sha256=rt.digest(PROGRAM.with_name('r712_m1_file.rs')),
                     backend_sha256=rt.digest(rt.ROOT/'crates/control-model/src/model.rs'))


def sign_grant(catalog, package_digest):
    from package_v020_file_owner import prepare as owner_grant
    from package_v020_file_client import prepare as client_grant
    from v020_task_vm_fixture import TASK_GRANT
    from test_v020_signed_scratch_vector import sign_scratch_fixture
    from verify_ed25519 import signature
    config = sha256((catalog / 'offline-config.bin').read_bytes()).digest()
    message = b'CYX/STARTUP-BUSINESS-TASK-SERVICES/v1' + config + package_digest + TASK_GRANT
    with tempfile.TemporaryDirectory() as temp:
        sig = sign_scratch_fixture(Path(temp), message)
    signature(rt.PUBLIC_KEY, message, sig)
    (catalog / 'business-task-services.bin').write_bytes(TASK_GRANT)
    (catalog / 'business-task-services.sig').write_bytes(sig)

    sources = rt.ROOT / 'user/v0199-control'
    owner = catalog / 'file-owner.elf'
    command = ['rustc', str(sources/'file_owner_read_fixture.rs'), '--edition=2024', '--target', rt.TARGET,
               '-Copt-level=2', '-Cpanic=abort', '-Crelocation-model=pic', '-Coverflow-checks=yes', '-Cstrip=debuginfo']
    for flag in ('-pie', '--no-dynamic-linker', '-Bsymbolic', '--no-undefined', '--build-id=none',
                 '-zmax-page-size=4096', '-zcommon-page-size=4096', '-T' + str(sources/'linker.ld')):
        command.append('-Clink-arg=' + flag)
    subprocess.run(command + ['-o', str(owner)], check=True, timeout=60)
    raw = (catalog/'offline-config.bin').read_bytes()
    business = (catalog/'business-package.elf').read_bytes()
    for name, (grant, message) in (
            ('file-owner', owner_grant(raw, owner.read_bytes(), 12_000_000)),
            ('file-client', client_grant(raw, business, owner.read_bytes(), 0, 1, 1, 1))):
        with tempfile.TemporaryDirectory() as temp:
            sig = sign_scratch_fixture(Path(temp), message)
        signature(rt.PUBLIC_KEY, message, sig)
        (catalog/(name + '.bin')).write_bytes(grant)
        (catalog/(name + '.sig')).write_bytes(sig)


def model_disk(catalog, disk):
    import v020_g1_genesis as genesis
    import verify_v020_sec_f as fs
    config = (catalog/'offline-config.bin').read_bytes()
    pages = fs.nonempty_pages(config)
    # The default signed volume names a different root principal from the
    # ordinary reader. Retain the signed root ACL and its exact checksum.
    owner = struct.unpack_from('<QQ', (catalog/'file-volume.bin').read_bytes(), 24)
    pages[fs.ACL] = genesis._acl(0, owner) + pages[fs.ACL][64:]
    data = MODEL.read_bytes()[8:].ljust(48, b'\0')
    node = fs.slot.inode(1, 1, len(data), fs.ROOT + 1)
    table = bytearray(pages[fs.INODE_START])
    table[len(node):2 * len(node)] = node
    pages[fs.INODE_START] = bytes(table)
    pages[fs.ROOT + 1] = data.ljust(fs.BLOCK_BYTES, b'\0')
    with fs.create_raw(disk) as handle:
        fs.write_pages(handle, pages)
    return genesis._verify_image(disk, pages, dict(
        fixture='read-only SEC-F volume', inode=1, model_coefficients_sha256=sha256(data[:44]).hexdigest()))


def build(fixture, target, *, role_handoff=False, role_ipc=False):
    # The ordinary business package and disposable FILE seed are identical.
    # Only the IPC run adds a full lifecycle roster and a signed 6 -> 7 edge.
    prepared = rt.prepare_signed_fixture(fixture, shutil.which('rustc'), CASE, 'off',
                                         compile_business, sign_grant)
    if role_ipc:
        import r712_role_ipc as ipc
        ipc.compile_roles(rt, fixture / 'ipc-roles')
    compile_kernel(fixture, target, role_handoff=role_handoff, role_ipc=role_ipc)
    if role_ipc:
        roles = fixture / 'ipc-roles'
        prepared.update(case='handoff-ipc', control_plane='on', ipc_source_sha256=rt.digest(ipc.PROBE),
                        control_roles={p.name: rt.digest(p) for p in sorted(roles.glob('*.elf'))})
        for name in ('role-services.bin', 'role-services.sig', 'lifecycle-packages.sig'):
            prepared['catalog_sha256'][name] = rt.digest(fixture / 'catalog' / name)
        rt.write_json(fixture / 'prepare.json', prepared)


def check_profile(cfgs, *, role_ipc=False):
    needed = {'cyxia_signed_resident', 'cyxia_business_package', 'cyxia_business_task_services',
              'cyxia_control_plane_disabled', 'cyxia_file_owner_package', 'cyxia_file_read_client',
              'cyxia_lifecycle_package_signature', 'cyxia_startup_catalog'}
    if role_ipc:
        needed.remove('cyxia_control_plane_disabled')
        needed.add('cyxia_role_services')
        require('cyxia_control_plane_disabled' not in cfgs, 'expected full IPC roster')
    require(needed <= cfgs and not cfgs.intersection({'cyxia_business_realtime', 'cyxia_mobile_roots',
                                                     'cyxia_linux_process'}), 'unexpected build profile')


def compile_kernel(fixture, target, *, role_handoff=False, role_ipc=False):
    from v0303_linux_process_fixture import sign_lifecycle
    from verify_ed25519 import signature
    catalog = fixture / 'catalog'
    env = {k: v for k, v in os.environ.items() if not k.startswith('CYXIA_')}
    env.update(CARGO_TARGET_DIR=str(target), CYXIA_STARTUP_CATALOG_DIR=str(catalog), CYXIA_CONTROL_PLANE='off')
    command = ['cargo', 'build', '--locked', '--offline', '--release', '--target', rt.TARGET,
               '-p', 'cyxia-kernel', '--bin', 'cyxia-kernel', '--features', 'prototype-memory',
               '--message-format=json-render-diagnostics']
    if role_ipc:
        import r712_role_ipc as ipc
        env.update(CYXIA_CONTROL_PLANE='on', CYXIA_STARTUP_ROLE_PACKAGES_DIR=str(fixture / 'ipc-roles'))
    if role_handoff or role_ipc:
        require('v040-role-handoff' in rt.REQUIRED_FEATURES, 'missing default handoff profile')
    for stage in ('unsigned', 'signed'):
        messages = fixture / (stage + '.jsonl')
        with messages.open('wb') as stdout, (fixture / (stage + '.log')).open('wb') as stderr:
            subprocess.run(command, env=env, stdout=stdout, stderr=stderr, cwd=rt.ROOT, check=True, timeout=900)
        rows = [json.loads(line) for line in messages.read_text().splitlines()]
        build_info, = [x for x in rows if x['reason'] == 'build-script-executed'
                       and 'cyxia-kernel@' in x['package_id']]
        message = Path(build_info['out_dir']) / 'startup-catalog/lifecycle-packages-to-sign.bin'
        if stage == 'unsigned':
            sign_lifecycle(fixture, message)
            if role_ipc:
                ipc.grant(rt, fixture, message)
    sig = (catalog / 'lifecycle-packages.sig').read_bytes()
    signature(rt.PUBLIC_KEY, message.read_bytes(), sig)
    cfgs = set(build_info['cfgs'])
    check_profile(cfgs, role_ipc=role_ipc)
    kernel = fixture / 'kernel.elf'
    shutil.copyfile(target / rt.TARGET / 'release/cyxia-kernel', kernel)
    image = kernel.read_bytes()
    require(sig in image and (catalog / 'business-package.elf').read_bytes() in image,
            'signed fixture missing from kernel')
    rt.write_json(fixture / 'build.json', dict(command=command, cfgs=sorted(cfgs), kernel_sha256=rt.digest(kernel)))


def progress_complete(events):
    return (any(name == 'V0303_CPU0_GENERAL_PROGRESS' and a > 0 for name, a, _, _ in events)
            and any(name == 'V020_SIGNED_BUSINESS_PROGRESS' and min(a, b, c) > 0
                    for name, a, b, c in events))


def capture_ready(words, events):
    # A fast root can finish before the first periodic resident report.
    # Only explicit failures bypass waiting for progress, never validation.
    return (any(w[0] == MAGIC and w[14] for w in words)
            or (len(words) == 4 and all(w[:2] == (MAGIC, 6) for w in words)
                and progress_complete(events)))


def check_boot(data, *, role_ipc=False):
    events = rt.decode(data)  # Check sequence, loss and terminal errors.
    require(progress_complete(events), 'incomplete CPU0 or worker progress')
    required = {'SMP_BOOT_OK': (4, 15, 0), 'CYXIA_CONTROL_PLANE': (0, 0, 1),
                'V0303_SIGNED_ATTACHMENT': (0, 0, 1), 'V040_SIGNED_ROLE_LOAD': (140, 5, 1),
                'V020_SIGNED_BUSINESS_READY': (1, 14, 0), 'V020_SEC_D_BOOT_RECONCILE': (0, 0, 0)}
    if role_ipc:
        required.update(CYXIA_CONTROL_PLANE=(1, 0, 1), V0303_SIGNED_ATTACHMENT=(1, 0, 1),
                        V040_SIGNED_ROLE_LOAD=(255, 0, 1))
    seen = {}
    for frame in rt.FrameDecoder().feed(data):
        name = frame.split(b' ', 1)[0].strip().decode('ascii', 'replace')
        require(name not in ('V020_SIGNED_CONTROL_READY', 'V020_SEC_D_BOOT_RECONCILE_REFUSED')
                and not name.startswith('RT_'), 'unexpected control or RT')
        if name in required:
            match = rt.ROW.fullmatch(frame)
            require(match and name not in seen, 'bad or duplicate boot marker')
            seen[name] = tuple(int(match[i]) for i in (2, 3, 4))
    require(seen == required, f'unexpected boot evidence {seen}')
    return seen


def summarize_roots(records):
    """Report partial observations even if a boot failed. Never infer lost work."""
    complete = {}
    incomplete = {}
    for slot in ('0', '1', '2', '3'):
        raw = records.get(slot, b'')
        try:
            complete[slot] = probe(raw, slot)
        except ValueError as exc:
            incomplete[slot] = dict(error=str(exc), bytes=len(raw))
            if len(raw) == WIRE.size:
                words = WIRE.unpack(raw)
                if words[0] == MAGIC:
                    incomplete[slot].update(phase=words[1], outputs=words[13], errno=words[14])
    result = dict(roots_observed=len(complete), incomplete=incomplete)
    if '2' in complete:
        # Phase 6 with errno=0 is reachable only after each negative and
        # terminal check in parent(). Count the stable Join replay once.
        child = complete['2']
        result['child'] = dict(submitted=1, accepted=int(bool(child['child_tid'])),
                               correct=int(child['correct']), failed=0, pending=0, truncated=0,
                               denied_spawn_separate=1, stale_join=1, expired_wait=1, terminal_replay=1,
                               anonymous_pages_outstanding=1 - child['unmapped_pages'])
    result.update(file_reads_acked=(complete['3']['file_bytes'] + 7) // 8 if '3' in complete else None,
                  cancellation=None, resource_ledger=None)
    return complete, result


HANDOFF = struct.Struct('<35Q')


def handoff_probe(raw):
    """Only for confirmed stopped guests. In-flight is not a settlement."""
    require(len(raw) == HANDOFF.size, 'invalid handoff probe extent')
    offered, withdrawn, settled, ipc, *rows = HANDOFF.unpack(raw)
    local = rows[16]
    denied, deferred = rows[29:31]
    turns, paid_returns, payloads = (rows[i:i + 4] for i in (17, 21, 25))
    entered, returned, cpu_ns, successes = (rows[i:i + 4] for i in range(0, 16, 4))
    outstanding = offered - withdrawn - settled
    require(0 <= outstanding <= 3 and settled > 0 and 0 < sum(cpu_ns[1:])
            and sum(successes) <= ipc <= settled, 'invalid worker settlement totals')
    require(successes[0] == 0
            and all(0 <= a - b <= 1 for a, b in zip(entered, returned))
            and turns[0] == paid_returns[0] == 0
            and sum(turns) + ipc + deferred == settled
            and denied <= sum(paid_returns)
            and all(n <= 8 * t for n, t in zip(paid_returns, turns))
            and all(p <= n for p, n in zip(payloads, successes))
            and all(0 <= n - paid <= 8 for n, paid in zip(returned[1:], paid_returns[1:]))
            and sum(entered[1:]) - sum(paid_returns) <= 8 * outstanding
            and sum(entered[1:]) - sum(returned[1:]) <= outstanding
            and any(n and debit for n, debit in zip(returned[1:], cpu_ns[1:])),
            'missing or inconsistent lower-EL return')
    return dict(offered=offered, withdrawn=withdrawn, settled=settled, outstanding=outstanding,
                local_settled=local, ipc_results=ipc, enters=entered, captures=returned, actor_cpu_ns=cpu_ns,
                ipc_successes=successes, worker_turns=turns, paid_returns=paid_returns, payload_sends=payloads,
                control_denials=denied, deferred_rpc=deferred)


def stopped_handoff(qmp, kernel_image, out, result):
    from check_elf import symbol

    def read(name, size, file):
        counter = symbol(kernel_image, name)
        require(counter['size'] == size, 'unexpected worker counter layout')
        saved = out / file
        qmp.execute('pmemsave', {'val': counter['pa'], 'size': size, 'filename': str(saved)})
        return saved.read_bytes()

    raw = read('V040_ROLE_HANDOFF', HANDOFF.size, 'handoff.bin')
    result['handoff_sha256'] = sha256(raw).hexdigest()
    failure = read('V040_ROLE_FAILURE', 32, 'role-failure.bin')
    result['role_failure'] = list(struct.unpack('<4Q', failure))
    # Preserve the bounded, potentially unsealed prefix for diagnostics
    # only. It is not a substitute for the signed accounting verdict.
    try:
        name = 'V020_SIGNED_CPU_BUDGET_TRACE'
        size = symbol(kernel_image, name)['size']
        if 0 < size <= 65 * 4096:
            prefix = read(name, size, 'budget-prefix.bin')
            result['budget_prefix_sha256'] = sha256(prefix).hexdigest()
    except (ValueError, KeyError, OSError) as error:
        result['budget_prefix_error'] = str(error)
    return raw


def capture(fixture, out, source, *, role_handoff=False, role_ipc=False):
    from v020_production_qemu import qemu_args, shutdown
    from verify_smp import boot_ram_mib
    from qmp_stdio import PipeTransport
    from run_qemu import Qmp
    import v020_g1_genesis as genesis

    out.mkdir()
    kernel = fixture / 'kernel.elf'
    binary = source / 'build/qemu-system-aarch64'
    result = dict(case=CASE, status='FAIL', formal_verdict=False, stopped_readback=False,
                  scope='Local functional test. Root 3 reads trained weights from a disposable FILE volume. No timing qualification.',
                  clock_domain='guest_monotonic', epoch=None, clock_error_bound_ns=None)
    if role_ipc:
        import r712_role_ipc as ipc
        role_handoff = True
        result.update(case='handoff-ipc', ipc_source_sha256=rt.digest(ipc.PROBE))
    qmp = transport = proc = None
    data = bytearray()
    records = {}
    try:
        rt.attest_production_qemu(binary, source)
        genesis.verify_image(fixture/'seed.raw', catalog=fixture/'catalog', public_key=fixture/'bootstrap-public.bin')
        disk = out / 'disposable.raw'
        result['preboot_disk'] = model_disk(fixture/'catalog', disk)
        cmd = qemu_args(str(binary), '', kernel, 0, scratch=disk, nic=False, rng=True, qmp_stdio=True)
        cmd[cmd.index('-m')+1] = str(boot_ram_mib(kernel.read_bytes())) + 'M'
        cmd += ['-L', str(source/'pc-bios')]
        probes = {k: item['pa'] + item['size'] - WIRE.size - {'2': 48, '3': 32}.get(k, 0)
                  for k, item in rt.root_probe_locations(kernel).items()}
        result.update(kernel_sha256=rt.digest(kernel), qemu_sha256=rt.digest(binary),
                      model_sha256=rt.digest(MODEL), cmd=cmd, addresses=probes)
        build_info = json.loads((fixture/'build.json').read_text())
        check_profile(set(build_info['cfgs']), role_ipc=role_ipc)
        if role_ipc:
            for name in ('role-services.sig', 'role-services.bin'):
                wire = (fixture/'catalog'/name).read_bytes()
                require(wire in kernel.read_bytes(), 'missing signed IPC grant')
                result[name + '_sha256'] = sha256(wire).hexdigest()
        prepare = json.loads((fixture/'prepare.json').read_text())
        if role_ipc:
            require(prepare['case'] == 'handoff-ipc' and prepare['control_plane'] == 'on'
                    and prepare['ipc_source_sha256'] == rt.digest(ipc.PROBE)
                    and len(prepare['control_roles']) == 8
                    and all(rt.digest(fixture/'ipc-roles'/k) == v for k, v in prepare['control_roles'].items()),
                    'IPC role inputs changed')
        result.update(workload=workload(), build_sha256=rt.digest(fixture/'build.json'),
                      package_sha256=rt.digest(fixture/'catalog/business-package.elf'),
                      test_key=prepare['test_signing_key'], prepare_sha256=rt.digest(fixture/'prepare.json'))
        business = prepare['business']
        kernel_image = kernel.read_bytes()
        require(all((fixture/'catalog'/name).read_bytes() in kernel_image
                    for name in ('business-package.elf', 'file-owner.elf', 'lifecycle-packages.sig')),
                'kernel does not contain the signed workload')
        require(build_info['kernel_sha256'] == result['kernel_sha256']
                and business['model_sha256'] == result['model_sha256']
                and business['package_sha256'] == result['package_sha256']
                and business['source_sha256'] == rt.digest(PROGRAM)
                and business['file_client_sha256'] == rt.digest(PROGRAM.with_name('r712_m1_file.rs'))
                and business['backend_sha256'] == rt.digest(rt.ROOT/'crates/control-model/src/model.rs')
                and all(rt.digest(fixture/'catalog'/k) == v for k, v in prepare['catalog_sha256'].items()),
                'build mismatch')
        deadline = time.monotonic() + rt.TIMEOUT_SECONDS
        with (out/'stderr.log').open('wb') as log:
            proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=log, bufsize=0)
        transport = PipeTransport(proc)
        qmp = Qmp(transport, deadline=deadline)
        require('QMP' in qmp.receive(deadline), 'missing QMP handshake')
        qmp.execute('qmp_capabilities')
        decoder = rt.FrameDecoder()
        events = []

        def read_probes():
            records.clear()
            for slot, pa in probes.items():
                path = out / f'root-{slot}.bin'
                qmp.execute('pmemsave', {'val': pa, 'size': WIRE.size, 'filename': str(path)})
                records[slot] = path.read_bytes()
            return records

        def pull():
            raw = base64.b64decode(qmp.execute('ringbuf-read', {
                'device': 'cyxlog', 'size': 1048576, 'format': 'base64'}))
            data.extend(raw)
            for frame in decoder.feed(raw):
                if (event := rt.payload_row(frame)) is not None:
                    events.append(event)

        while time.monotonic() < deadline - 4:
            time.sleep(0.5)
            pull()
            words = [WIRE.unpack(raw) for raw in read_probes().values()]
            if capture_ready(words, events):
                if role_ipc and not any(w[14] for w in words):
                    # Live samples only guide the stop point. Re-read all
                    # probes after QMP has confirmed the paused state.
                    if not ipc.finished(ipc.read(qmp, kernel_image, out)):
                        continue
                break
        qmp.execute('stop')
        pull()
        while decoder.buffer and time.monotonic() < deadline - 3:
            qmp.execute('cont')
            time.sleep(0.05)
            qmp.execute('stop')
            pull()
        status = qmp.execute('query-status')
        require(status.get('running') is False and status.get('status') == 'paused',
                'unconfirmed stopped readback')
        read_probes()
        result['stopped_readback'] = True
        if role_handoff:
            raw = stopped_handoff(qmp, kernel_image, out, result)
            result['handoff'] = handoff_probe(raw)
            require(not any(result['role_failure']), 'worker failed before release')
            if role_ipc:
                stats = result['handoff']
                require(stats['local_settled'] and stats['captures'][0] and stats['actor_cpu_ns'][0],
                        'full roster missing local role execution')
                result['ipc'] = ipc.validate(ipc.read(qmp, kernel_image, out), result['handoff'])
        result['boot'] = check_boot(bytes(data), role_ipc=role_ipc)
        result['probes'], result['accounting'] = summarize_roots(records)
        require(not result['accounting']['incomplete'], 'incomplete or invalid ordinary inference')
        cpus = qmp.execute('query-cpus-fast')
        require(sorted(cpu['cpu-index'] for cpu in cpus) == [0, 1, 2, 3], 'unexpected CPU inventory')
        result['guest_cpu_indices'] = [cpu['cpu-index'] for cpu in cpus]
        result['status'] = 'PASS'
    except Exception as error:
        result.update(error=str(error))
        # UART rejection can precede the normal stopped sample. Keep it a
        # failure even if a separate postmortem memory read succeeds.
        if role_handoff and qmp:
            # The verdict is already FAIL. Give the postmortem one bounded
            # allowance even if the original guest deadline expired.
            qmp.deadline = time.monotonic() + 5.0
            try:
                qmp.execute('stop')
                status = qmp.execute('query-status')
                if status.get('running') is False and status.get('status') == 'paused':
                    if not result['stopped_readback']:
                        raw = stopped_handoff(qmp, kernel_image, out, result)
                        result['postmortem_only'] = list(HANDOFF.unpack(raw))
                    from v0303_linux_process_fixture import terminal_report_locations, capture_terminal_reports
                    locations, errors = terminal_report_locations(kernel_image, rt.decode_elf(kernel_image))

                    def capture_stop(name, location):
                        path = out / name
                        qmp.execute('pmemsave', {'val': location['pa'], 'size': location['size'],
                                                  'filename': str(path)})
                        return path.read_bytes()

                    reports, read_errors, evidence = capture_terminal_reports(locations, capture_stop)
                    result.update(terminal_reports=reports, terminal_errors={**errors, **read_errors},
                                  terminal_raw_evidence=evidence)
            except Exception as diagnostic:
                result['postmortem_error'] = str(diagnostic)
        # Keep live/partial samples on disk, outside the confirmed denominator.
        result['probes'], result['accounting'] = summarize_roots(records if result['stopped_readback'] else {})
        raise
    finally:
        if qmp:
            qmp.deadline = None
        if proc:
            shutdown(proc, qmp)
        if transport:
            transport.close()
        if qmp:
            (out/'qmp.jsonl').write_text(''.join(json.dumps(row)+'\n' for row in qmp.transcript))
        (out/'uart.bin').write_bytes(data)
        result['uart_sha256'] = sha256(data).hexdigest()
        result['readback_sha256'] = {k: sha256(v).hexdigest() for k, v in records.items()}
        rt.write_json(out/'result.json', result)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--fixture', type=Path, required=True)
    parser.add_argument('--target', type=Path, default=rt.ROOT/'target/r712-m1')
    parser.add_argument('--qemu-source', type=Path, default=rt.ROOT/'target/r712-qemu')
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--reuse-build', action='store_true')
    parser.add_argument('--role-handoff', action='store_true',
                        help='Build with v040-role-handoff and require measured worker execution')
    parser.add_argument('--role-ipc', action='store_true',
                        help='Separate full-roster test with a signed IPC edge, including role handoff')
    options = parser.parse_args()
    options.output.parent.mkdir(parents=True, exist_ok=True)
    if not options.reuse_build:
        options.fixture.parent.mkdir(parents=True, exist_ok=True)
        build(options.fixture.resolve(), options.target.resolve(),
              role_handoff=options.role_handoff, role_ipc=options.role_ipc)
    capture(options.fixture.resolve(), options.output.resolve(), options.qemu_source.resolve(),
            role_handoff=options.role_handoff, role_ipc=options.role_ipc)
    print('PASS', options.output/'result.json')
