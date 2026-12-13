"""Isolated regressions of actual snapshot and runner functions (no Guest/IO)."""
import ast
import contextlib
import hashlib
import io
import json
import tempfile
import socket
from pathlib import Path
import re
from types import SimpleNamespace
import unittest

# Full producer field inventory, independently transcribed from user.rs and
# user/ai.rs. Values below are synthetic, not claimed as runtime evidence.
OBJECTS = (b'OFD_OBJECTS live=0 references=0 retired=0 capacity=128 epolls=0 '
           b'watches=0 fd_refs=0 staged_refs=0 inflight_refs=0 staged_messages=0 '
           b'inflight_messages=0 inotify_instances=0 inotify_watches=0 inotify_events=0')
COUNTERS = (b' requests=3 proposals=2 approved=2 denied=0 capacity=0 invalid=1 '
            b'failed=0 committed=2 granted=2 released=2 grant_units=4 release_units=4 '
            b'ai=1 guard=1 cancelled=1 enters=0 returns=0 elapsed_ms=0 last_model=7 '
            b'last_errno=22')
MESSAGES = b'AI_DOMAIN name=ancillary_messages' + COUNTERS
REFERENCES = b'AI_DOMAIN name=ancillary_references' + COUNTERS
SHARED = (b'SHARED_OBJECTS available=true objects=0 pages=0 mappings=0 '
          b'description_refs=0 mapping_refs=0 free_pages=4096 grant_reserved=0 '
          b'grant_used=0 metadata_capacity=16 page_capacity=4096 MECHANISM')


def shared_frame(row=SHARED):
    return b'\n'.join((b'AI_SYSTEM schema=1', MESSAGES, REFERENCES, OBJECTS,
                       row, b'AI_SYSTEM_END', b''))


def require(ok, message):
    if not ok:
        raise ValueError(message)


class Console:
    def __init__(self, payload):
        # The old command's receipt must not be included in this snapshot.
        previous = OBJECTS.replace(b'live=0', b'live=99') + b'\r\n'
        self.at = len(previous)
        self.raw = previous + payload

    def command(self, command):
        if command != 'ai system':
            raise AssertionError(command)
        return self.at

    def until(self, pattern, at):
        match = re.search(pattern, self.raw[at:], re.MULTILINE)
        if match is None:
            raise TimeoutError('fixture missing expected boundary')
        return match


class RightsSnapshotTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        path = Path(__file__).with_name('os_signal_restart.py')
        module = ast.parse(path.read_bytes(), filename=str(path))
        function = next(node for node in module.body
                        if isinstance(node, ast.FunctionDef) and node.name == 'rights_snapshot')
        namespace = {'re': re, 'pc': SimpleNamespace(require=require)}
        exec(compile(ast.Module(body=[function], type_ignores=[]), str(path), 'exec'), namespace)
        cls.snapshot = staticmethod(namespace['rights_snapshot'])

    def parse(self, objects=OBJECTS, messages=MESSAGES, references=REFERENCES, sep=b'\r\n'):
        return self.snapshot(Console(sep.join((b'AI_SYSTEM schema=1', messages, references,
                                              objects, b'AI_SYSTEM_END', b''))))

    def test_complete_producer_fields(self):
        result = self.parse()
        self.assertEqual(result['objects'], dict(live=0, references=0, retired=0,
                         capacity=128, epolls=0, watches=0, fd_refs=0, staged_refs=0,
                         inflight_refs=0, staged_messages=0, inflight_messages=0,
                         inotify_instances=0, inotify_watches=0, inotify_events=0))
        expected = dict(requests=3, proposals=2, approved=2, denied=0, capacity=0,
                        invalid=1, failed=0, committed=2, granted=2, released=2,
                        grant_units=4, release_units=4, ai=1, guard=1, cancelled=1,
                        enters=0, returns=0, elapsed_ms=0, last_model=7, last_errno=22)
        self.assertEqual(result['domains'], dict(ancillary_messages=expected,
                                                ancillary_references=expected))

    def test_lf_and_extra_numeric_field(self):
        result = self.parse(objects=OBJECTS + b' optional_counter=18446744073709551615', sep=b'\n')
        self.assertEqual(result['objects']['optional_counter'], 2**64 - 1)

    def test_conflicting_duplicate(self):
        with self.assertRaises(ValueError):
            self.parse(objects=OBJECTS.replace(b'live=0', b'live=1 live=0'))

    def test_equal_duplicate(self):
        with self.assertRaises(ValueError):
            self.parse(objects=OBJECTS.replace(b'live=0', b'live=0 live=0'))

    def test_numeric_suffix(self):
        with self.assertRaises(ValueError):
            self.parse(objects=OBJECTS.replace(b'live=0', b'live=0junk'))

    def test_embedded_key(self):
        with self.assertRaises(ValueError):
            self.parse(objects=OBJECTS.replace(b'live=0', b'not-live=0'))

    def test_missing_required_field(self):
        with self.assertRaises(ValueError):
            self.parse(objects=OBJECTS.replace(b'live=0 ', b''))

    def test_duplicate_row(self):
        with self.assertRaises(ValueError):
            self.parse(objects=OBJECTS + b'\r\n' + OBJECTS)

    def test_negative_required_value(self):
        with self.assertRaises(ValueError):
            self.parse(objects=OBJECTS.replace(b'live=0', b'live=-1'))

    def test_duplicate_optional_field(self):
        with self.assertRaises(ValueError):
            self.parse(objects=OBJECTS + b' retired=0')

    def test_malformed_optional_field(self):
        with self.assertRaises(ValueError):
            self.parse(objects=OBJECTS + b' extra=-1')

    def test_unparsed_token(self):
        with self.assertRaises(ValueError):
            self.parse(objects=OBJECTS + b' garbage')

    def test_domain_duplicate(self):
        with self.assertRaises(ValueError):
            self.parse(messages=MESSAGES + b' released=2')

    def test_domain_malformed(self):
        with self.assertRaises(ValueError):
            self.parse(references=REFERENCES.replace(b'grant_units=4', b'grant_units=4x'))

    def test_domain_missing(self):
        with self.assertRaises(ValueError):
            self.parse(messages=MESSAGES.replace(b' cancelled=1', b''))

    def test_domain_duplicate_row(self):
        with self.assertRaises(ValueError):
            self.parse(references=REFERENCES + b'\r\n' + REFERENCES)

    def test_empty_duplicate_row(self):
        with self.assertRaises(ValueError):
            self.parse(objects=OBJECTS + b'\r\nOFD_OBJECTS')

    def test_unrelated_domain_ignored(self):
        result = self.parse(messages=MESSAGES + b'\r\nAI_DOMAIN name=ancillary_messages_other state=off')
        self.assertEqual(result['domains']['ancillary_messages']['granted'], 2)




    def framed(self, *rows):
        return self.snapshot(Console(b'\r\n'.join((*rows, b''))))

    def test_frame_prompt_suffix(self):
        result = self.framed(b'AI_SYSTEM schema=1 architecture=x86_64 cpus=4',
                             MESSAGES, REFERENCES, OBJECTS, b'AI_SYSTEM_END', b'cyxia:/> ')
        self.assertEqual(result['objects']['live'], 0)

    def test_frame_missing_header(self):
        with self.assertRaises(ValueError):
            self.framed(MESSAGES, REFERENCES, OBJECTS, b'AI_SYSTEM_END')

    def test_frame_wrong_schema(self):
        with self.assertRaises(ValueError):
            self.framed(b'AI_SYSTEM schema=2', MESSAGES, REFERENCES, OBJECTS, b'AI_SYSTEM_END')

    def test_frame_schema_suffix(self):
        with self.assertRaises(ValueError):
            self.framed(b'AI_SYSTEM schema=10', MESSAGES, REFERENCES, OBJECTS, b'AI_SYSTEM_END')

    def test_frame_duplicate_schema(self):
        with self.assertRaises(ValueError):
            self.framed(b'AI_SYSTEM schema=1 schema=2', MESSAGES, REFERENCES, OBJECTS, b'AI_SYSTEM_END')

    def test_frame_duplicate_header(self):
        with self.assertRaises(ValueError):
            self.framed(b'AI_SYSTEM schema=1', b'AI_SYSTEM schema=1',
                        MESSAGES, REFERENCES, OBJECTS, b'AI_SYSTEM_END')

    def test_frame_duplicate_end(self):
        with self.assertRaises(ValueError):
            self.framed(b'AI_SYSTEM schema=1', MESSAGES, REFERENCES, OBJECTS,
                        b'AI_SYSTEM_END', b'AI_SYSTEM_END')

    def test_frame_malformed_end(self):
        with self.assertRaises((ValueError, TimeoutError)):
            self.framed(b'AI_SYSTEM schema=1', MESSAGES, REFERENCES, OBJECTS, b'AI_SYSTEM_END junk')

    def test_frame_unanchored_end(self):
        with self.assertRaises((ValueError, TimeoutError)):
            self.framed(b'AI_SYSTEM schema=1', MESSAGES, REFERENCES, OBJECTS, b'junk AI_SYSTEM_END')

    def test_frame_missing_end(self):
        with self.assertRaises((ValueError, TimeoutError)):
            self.framed(b'AI_SYSTEM schema=1', MESSAGES, REFERENCES, OBJECTS)

    def test_frame_rows_after_end(self):
        for row in (OBJECTS, MESSAGES, REFERENCES):
            with self.subTest(row=row), self.assertRaises(ValueError):
                self.framed(b'AI_SYSTEM schema=1', *(r for r in (OBJECTS, MESSAGES, REFERENCES) if r != row),
                            b'AI_SYSTEM_END', row)

    def test_frame_all_rows_after_end(self):
        with self.assertRaises(ValueError):
            self.framed(b'AI_SYSTEM schema=1', b'AI_SYSTEM_END', MESSAGES, REFERENCES, OBJECTS)

    def test_frame_rows_before_header(self):
        with self.assertRaises(ValueError):
            self.framed(OBJECTS, b'AI_SYSTEM schema=1', MESSAGES, REFERENCES, b'AI_SYSTEM_END')

    def test_frame_duplicate_row_outside(self):
        with self.assertRaises(ValueError):
            self.framed(b'AI_SYSTEM schema=1', MESSAGES, REFERENCES, OBJECTS,
                        b'AI_SYSTEM_END', OBJECTS)

    def test_shared_snapshot_strict_fields_and_frame(self):
        result = self.snapshot(Console(shared_frame()), include_shared_objects=True)
        self.assertEqual(result['shared_objects']['free_pages'], 4096)
        for row in (SHARED.replace(b'objects=0', b'objects=1 objects=0'),
                    SHARED.replace(b'objects=0', b'objects=0.5'),
                    SHARED.replace(b'available=true', b'available=false'),
                    SHARED.replace(b'pages=0', b'pages=0 extra=bad', 1)):
            with self.subTest(row=row), self.assertRaises(ValueError):
                self.snapshot(Console(shared_frame(row)), include_shared_objects=True)
        for payload in (SHARED + b'\n' + shared_frame(),
                        shared_frame() + SHARED + b'\n'):
            with self.subTest(payload=payload), self.assertRaises(ValueError):
                self.snapshot(Console(payload), include_shared_objects=True)

    def test_shared_snapshot_replay_original_window(self):
        console = Console(shared_frame())
        initial = self.snapshot(console, include_shared_objects=True)

        def forbidden(command):
            raise AssertionError('replay issued a new command: ' + command)

        console.command = forbidden
        console.raw += b'UNRELATED asynchronous diagnostic\n'
        self.assertEqual(self.snapshot(console, include_shared_objects=True,
                                      replay_at=console.at), initial)
        for suffix in (SHARED + b'\n', OBJECTS + b'\n', b'AI_SYSTEM_END\n',
                       shared_frame()):
            with self.subTest(suffix=suffix), self.assertRaises(ValueError):
                altered = Console(console.raw[console.at:] + suffix)
                altered.command = forbidden
                self.snapshot(altered, include_shared_objects=True, replay_at=altered.at)


class TerminalTests(unittest.TestCase):
    def exercise(self, scenario, verify_reclamation=True, marker='SOCKET_RIGHTS_PROBE', prepare=None, probe_timeout=20, terminal_record=b'USER pid=7 Exited code=0'):
        """Independent synthetic process/console, not a QEMU or Guest execution."""
        class Process:
            returncode = None
            def poll(self): return self.returncode
            def wait(self, timeout):
                if scenario == 'timeout' and self.returncode is None:
                    raise TimeoutError('synthetic shutdown timeout')
                return self.returncode
            def terminate(self): self.returncode = -15
            def kill(self): self.returncode = -9
        process = Process()
        # Use real snapshot parsing for these synthetic terminal-window controls.
        def rights_frame(initial):
            counters = COUNTERS
            if initial:
                for key, value in ((b'granted', b'2'), (b'released', b'2'),
                                   (b'grant_units', b'4'), (b'release_units', b'4')):
                    counters = counters.replace(b' ' + key + b'=' + value,
                                                b' ' + key + b'=0')
            return b'\n'.join((b'AI_SYSTEM schema=1',
                               b'AI_DOMAIN name=ancillary_messages' + counters,
                               b'AI_DOMAIN name=ancillary_references' + counters,
                               OBJECTS, b'AI_SYSTEM_END', b''))
        def rights_suffix(kind):
            return {
                'noise': b'UNRELATED asynchronous diagnostic\n',
                'duplicate': OBJECTS + b'\n',
                'conflict': OBJECTS.replace(b'live=0', b'live=1') + b'\n',
                'end': b'AI_SYSTEM_END\n',
                'frame': rights_frame(False),
            }[kind]
        class Console:
            def __init__(self, sock, process, capture_path):
                self.raw = bytearray(); self.commands = []; self.capture_path = capture_path
                capture_path.write_bytes(b''); self.drained = False; self.after_quit = False
                self.sock = self
                self.rights_snapshots = 0
            def recv(self, size, flags=0):
                if scenario == 'missing_eof': raise BlockingIOError()
                return b''
            def append(self, raw):
                self.raw.extend(raw)
                with self.capture_path.open('ab') as stream: stream.write(raw)
            def command(self, command):
                if (command == 'ai system' and self.rights_snapshots == 1
                        and scenario.startswith('rights_before_')):
                    self.append(rights_suffix(scenario[len('rights_before_'):]))
                at = len(self.raw); self.commands.append({'command':command, 'serial_offset':at})
                if command == 'ai system' and scenario.startswith('rights_'):
                    self.append(rights_frame(self.rights_snapshots == 0))
                    self.rights_snapshots += 1
                    return at
                if command == 'ai system' and marker == 'SHARED_OBJECT_PROBE':
                    self.append(shared_frame())
                    return at
                prefix = marker.encode()
                start = prefix + b' START\n' if marker in ('SOCKET_RIGHTS_PROBE', 'SHARED_OBJECT_PROBE') else b''
                if marker == 'SIGNAL_RESTART_PROBE' and scenario in ('signal_start', 'signal_duplicate_start'):
                    start = prefix + b' START\n'
                    if scenario == 'signal_duplicate_start': start += start
                if scenario == 'missing_start': start = b''
                launch = b'ELF pid=7 started;\n'
                stages = start + prefix + b' SELF_CYCLE PASS\n' + prefix + b' PASS\n'
                terminal = terminal_record + b'\n'
                payload = launch + stages + terminal
                if scenario == 'stages_before_launch': payload = stages + launch + terminal
                if scenario == 'stages_after_exit': payload = launch + terminal + stages
                if scenario == 'duplicate_launch': payload = launch + launch + stages + terminal
                if scenario == 'prefixed_stage': payload = launch + stages + b'junk ' + prefix + b' PASS\n' + terminal
                if scenario == 'other_pid_lifetime': payload = launch + b'ELF pid=8 started;\nUSER pid=8 Exited code=0\n' + stages + terminal
                self.append(payload)
                return at
            def until(self, pattern, start=0, timeout=30):
                if pattern == b'PROMPT': return re.search(b'PROMPT', b'PROMPT')
                if scenario == 'early_failure' and b'Exited' in pattern: raise ValueError('guest failure')
                match = re.search(pattern, self.raw[start:], re.MULTILINE)
                if not match: raise TimeoutError(repr(pattern))
                return match
            def pump(self, *, require_running=True):
                if not self.drained:
                    self.drained = True
                    if scenario == 'late_failure': self.append(b'SOCKET_RIGHTS_PROBE FAIL: late failure\n')
                    if scenario == 'late_io_error': raise OSError('synthetic serial error')
                    if scenario == 'shared_prequit_row': self.append(SHARED + b'\n')
                    if scenario == 'premature_nonzero': process.returncode = 7
                    if scenario == 'premature_zero': process.returncode = 0
                if process.returncode == 0 and not self.after_quit:
                    self.after_quit = True
                    if scenario == 'post_quit_failure': self.append(b'SOCKET_RIGHTS_PROBE FAIL: after quit\n')
                    if scenario == 'post_quit_bare_fail': self.append(b'SOCKET_RIGHTS_PROBE FAIL')
                    if scenario == 'post_quit_bare_result_fail': self.append(b'SOCKET_RIGHTS_PROBE RESULT FAIL')
                    if scenario == 'post_quit_failure_atomicity': self.append(marker.encode() + b' FAILURE_ATOMICITY')
                    if scenario == 'post_quit_duplicate_terminal': self.append(terminal_record + b'\n')
                    if scenario == 'post_quit_duplicate_launch': self.append(b'ELF pid=7 started;\n')
                    if scenario == 'post_quit_io': raise OSError('synthetic post-quit error')
                    suffixes = {
                        'shared_postquit_row': SHARED + b'\n',
                        'shared_postquit_conflict': SHARED.replace(b'objects=0', b'objects=1') + b'\n',
                        'shared_postquit_frame': shared_frame(),
                        'shared_postquit_ofd': OBJECTS + b'\n',
                        'shared_postquit_end': b'AI_SYSTEM_END\n',
                        'shared_postquit_noise': b'UNRELATED asynchronous diagnostic\n',
                    }
                    if scenario in suffixes: self.append(suffixes[scenario])
                    if scenario.startswith('rights_after_'):
                        self.append(rights_suffix(scenario[len('rights_after_'):]))
                if re.search(rb'_PROBE (?:RESULT )?FAIL[\s:]', self.raw):
                    raise ValueError('guest failure')
        class Qmp:
            def __init__(self, sock): pass
            def receive(self, deadline): pass
            def execute(self, cmd):
                if cmd == 'quit' and scenario not in ('timeout', 'unknown_exit'):
                    process.returncode = 7 if scenario == 'shutdown_nonzero' else 0
        def digest(path): return hashlib.sha256(path.read_bytes()).hexdigest()
        def write_json(path, obj): path.write_text(json.dumps(obj, indent=2)+'\n')
        def snapshot(console):
            n = len(console.commands)
            return dict(objects=dict(capacity=128, live=0), domains={
                k:dict(granted=n, released=n, grant_units=n, release_units=n, cancelled=0)
                for k in ('ancillary_messages', 'ancillary_references')})
        path = Path(__file__).with_name('os_signal_restart.py')
        env = dict(__file__=str(path), Path=Path, json=json, re=re, socket=socket,
            pc=SimpleNamespace(require=require, sha=digest, read_json=lambda p:json.loads(p.read_text()),
                               write_json=write_json, executable=lambda x:x, env=lambda:{},
                               qemu_identity=lambda x:{'synthetic':x}),
            os_x86=SimpleNamespace(producer_sources=lambda x:{'synthetic':True},
                                   launch_argv=lambda *a,**k:['qemu','-serial','dummy']),
            os_smoke=SimpleNamespace(Console=Console, connect=lambda *a:None, PROMPT=b'PROMPT'),
            Qmp=Qmp, subprocess=SimpleNamespace(Popen=lambda *a,**k:process, DEVNULL=-3,
                                               TimeoutExpired=TimeoutError),
            time=SimpleNamespace(monotonic=lambda:0.,sleep=lambda x:None), tempfile=tempfile,
            native_lease=lambda *a:contextlib.nullcontext(), DEFAULT_NATIVE_LOCK=None,
            idle_native_host=lambda:None, create_disk=lambda p:p, rights_snapshot=snapshot)
        function = next(node for node in ast.parse(path.read_bytes()).body
                        if isinstance(node, ast.FunctionDef) and node.name == 'run_probe')
        exec(compile(ast.Module(body=[function], type_ignores=[]), str(path), 'exec'), env)
        observe = None
        if scenario.startswith('rights_'):
            snapshot_fn = next(node for node in ast.parse(path.read_bytes()).body
                               if isinstance(node, ast.FunctionDef) and node.name == 'rights_snapshot')
            exec(compile(ast.Module(body=[snapshot_fn], type_ignores=[]), str(path), 'exec'), env)
        if marker == 'SHARED_OBJECT_PROBE':
            # Use the actual two production-facing observer functions, not the
            # synthetic ancillary snapshot stub used for the other tests.
            snapshot_fn = next(node for node in ast.parse(path.read_bytes()).body
                               if isinstance(node, ast.FunctionDef) and node.name == 'rights_snapshot')
            shared_path = path.with_name('os_shared_object_probe.py')
            observe_fn = next(node for node in ast.parse(shared_path.read_bytes()).body
                              if isinstance(node, ast.FunctionDef) and node.name == 'observe_reclamation')
            exec(compile(ast.Module(body=[snapshot_fn], type_ignores=[]), str(path), 'exec'), env)
            exec(compile(ast.Module(body=[observe_fn], type_ignores=[]), str(shared_path), 'exec'), env)
            observe = env['observe_reclamation']
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); build = root/'build'; build.mkdir()
            (build/'boot.bin').write_bytes(b'SYNTHETIC NOT AN IMAGE')
            write_json(build/'build-manifest.json',dict(status='BUILT_NOT_RUN', artifacts={'boot.bin':digest(build/'boot.bin')}))
            output=root/'run'
            with contextlib.redirect_stdout(io.StringIO()):
                rc = env['run_probe'](build,output,'socket-rights-probe',marker,
                                      ('SELF_CYCLE',), verify_reclamation=verify_reclamation,
                                      prepare=prepare, probe_timeout=probe_timeout,
                                      observe_exit=observe)
            result=json.loads((output/'result.json').read_text())
            raw=(output/'serial.raw').read_bytes()
            return rc,result,raw,process.returncode

    def test_clean(self):
        rc,result,raw,actual=self.exercise('clean')
        self.assertEqual((rc,result['status'],actual,result.get('qemu_exit_code')),(0,'PASS',0,0))
        self.assertEqual(result['serial_sha256'],hashlib.sha256(raw).hexdigest())

    def test_eof_bare_failure_token(self):
        for scenario in ('post_quit_bare_fail', 'post_quit_bare_result_fail'):
            with self.subTest(scenario=scenario):
                rc,result,raw,actual=self.exercise(scenario)
                print(scenario, 'rc=',rc,'status=',result['status'],'qemu_exit=',actual,'eof=',result.get('serial_eof'),'tail=',repr(raw[-45:]))
                self.assertEqual((rc,result['status']),(1,'FAIL'))

    def test_eof_nonfailure_prefix(self):
        rc,result,raw,actual=self.exercise('post_quit_failure_atomicity', marker='GENERIC_PROBE')
        print('prefix_control',rc,result['status'],repr(raw[-45:]))
        self.assertEqual((rc,result['status']),(0,'PASS'))

    def test_strict_socket_eof_nonfailure_same_family(self):
        rc,result,_,_=self.exercise('post_quit_failure_atomicity')
        self.assertEqual((rc,result['status']),(1,'FAIL'))

    def test_strict_socket_missing_start(self):
        rc,result,_,_=self.exercise('missing_start')
        self.assertEqual((rc,result['status']),(1,'FAIL'))

    def test_prepare_and_timeout_interface(self):
        calls=[]
        def prepare(console):
            calls.append(len(console.commands))
        rc,result,_,_=self.exercise('clean', prepare=prepare, probe_timeout=60)
        self.assertEqual((rc,result['status'],calls),(0,'PASS',[0]))
        self.assertEqual(result['qemu'],{'synthetic':'qemu'})

    def test_strict_probe_terminal_receipt_identity(self):
        cases = ((b'USER pid=7 Exited code=0', 0),
                 (b'USER pid=7 Exited code=0 free_pages=64 fault=0x0 far=0x0', 0),
                 (b'USER pid=8 Exited code=0', 1),
                 (b'USER pid=7 Exited code=7', 1),
                 (b'USER pid=7 Exited code=0x', 1),
                 (b'USER pid=7 Exited code=0.5', 1),
                 (b'USER pid=7 Exited code=0-1', 1),
                 (b'USER pid=7 Exited code=0 code=7', 1))
        for marker in ('SCM_PROBE', 'SOCKET_RIGHTS_PROBE', 'SIGNAL_RESTART_PROBE'):
            for record, expected in cases:
                with self.subTest(marker=marker, record=record):
                    rc, result, raw, _ = self.exercise('clean', marker=marker, terminal_record=record)
                    self.assertEqual(rc, expected)
                    self.assertEqual(result['serial_sha256'], hashlib.sha256(raw).hexdigest())

    def test_strict_probe_late_duplicate_terminal_receipt(self):
        for marker in ('SCM_PROBE', 'SOCKET_RIGHTS_PROBE', 'SIGNAL_RESTART_PROBE'):
            with self.subTest(marker=marker):
                rc, result, raw, _ = self.exercise('post_quit_duplicate_terminal', marker=marker)
                self.assertEqual(rc, 1)
                self.assertTrue(result['serial_eof'])
                self.assertEqual(raw.count(b'USER pid=7 Exited code=0'), 2)
                self.assertEqual(result['serial_sha256'], hashlib.sha256(raw).hexdigest())

    def test_strict_probe_process_lifetime(self):
        for marker in ('SCM_PROBE', 'SOCKET_RIGHTS_PROBE', 'SIGNAL_RESTART_PROBE'):
            for scenario, expected in (('clean', 0), ('other_pid_lifetime', 0),
                    ('stages_before_launch', 1), ('stages_after_exit', 1),
                    ('duplicate_launch', 1), ('prefixed_stage', 1),
                    ('post_quit_duplicate_launch', 1)):
                with self.subTest(marker=marker, scenario=scenario):
                    rc, result, raw, actual = self.exercise(scenario, marker=marker)
                    print(marker, scenario, 'rc=', rc, 'status=', result['status'],
                          'eof=', result.get('serial_eof'), 'qemu_exit=', actual,
                          'error=', result.get('error'), 'terminal_errors=', result.get('terminal_errors'),
                          'raw=', repr(raw))
                    self.assertEqual((rc,result['status']), (expected,'PASS' if expected == 0 else 'FAIL'))
                    self.assertEqual(result['serial_sha256'], hashlib.sha256(raw).hexdigest())
                    self.assertTrue(result['serial_eof'])
                    self.assertEqual(actual, 0)

    def test_signal_start_receipt(self):
        for scenario, expected in (('signal_start', 0), ('signal_duplicate_start', 1)):
            with self.subTest(scenario=scenario):
                rc, result, raw, _ = self.exercise(scenario, marker='SIGNAL_RESTART_PROBE')
                self.assertEqual(rc, expected)
                self.assertEqual(result['serial_sha256'], hashlib.sha256(raw).hexdigest())

    def test_shared_probe_rechecks_snapshot_through_eof(self):
        for scenario in ('clean', 'shared_postquit_noise', 'shared_prequit_row',
                         'shared_postquit_row', 'shared_postquit_conflict',
                         'shared_postquit_frame', 'shared_postquit_ofd', 'shared_postquit_end'):
            with self.subTest(scenario=scenario):
                rc, result, raw, actual = self.exercise(scenario, False, marker='SHARED_OBJECT_PROBE')
                expected = int(scenario not in ('clean', 'shared_postquit_noise'))
                self.assertEqual((rc, result['status']), (expected, 'FAIL' if expected else 'PASS'))
                self.assertEqual(actual, 0)
                self.assertTrue(result['serial_eof'])
                self.assertEqual(result['serial_sha256'], hashlib.sha256(raw).hexdigest())
                if expected:
                    self.assertTrue(any('final shared-object snapshot' in error
                                        for error in result['terminal_errors']))

    def test_shared_probe_strict_terminal_and_lifecycle(self):
        for scenario, terminal, expected in (
                ('clean', b'USER pid=7 Exited code=0', 0),
                ('clean', b'USER pid=7 Exited code=0.5', 1),
                ('clean', b'USER pid=7 Exited code=0-1', 1),
                ('clean', b'USER pid=7 Exited code=0 code=7', 1),
                ('stages_before_launch', b'USER pid=7 Exited code=0', 1),
                ('stages_after_exit', b'USER pid=7 Exited code=0', 1),
                ('duplicate_launch', b'USER pid=7 Exited code=0', 1),
                ('prefixed_stage', b'USER pid=7 Exited code=0', 1),
                ('post_quit_duplicate_launch', b'USER pid=7 Exited code=0', 1),
                ('post_quit_duplicate_terminal', b'USER pid=7 Exited code=0', 1)):
            with self.subTest(scenario=scenario, terminal=terminal):
                rc, result, raw, actual = self.exercise(scenario, False, marker='SHARED_OBJECT_PROBE',
                                                         terminal_record=terminal)
                self.assertEqual((rc, result['status']), (expected, 'FAIL' if expected else 'PASS'))
                self.assertEqual(actual, 0)
                self.assertTrue(result['serial_eof'])
                self.assertEqual(result['serial_sha256'], hashlib.sha256(raw).hexdigest())

    def test_timeout_invalid(self):
        for timeout in (0,121):
            with self.subTest(timeout=timeout), self.assertRaises(ValueError):
                self.exercise('clean', probe_timeout=timeout)

    def test_rights_snapshot_terminal_windows(self):
        # No Guest or hardware is involved. Two valid original observations
        # must remain unambiguous within their respective command windows.
        cases = [('rights_clean', 0)]
        for window in ('before', 'after'):
            cases.extend((f'rights_{window}_{kind}', int(kind != 'noise'))
                         for kind in ('noise', 'duplicate', 'conflict', 'end', 'frame'))
        for marker in ('SCM_PROBE', 'SOCKET_RIGHTS_PROBE'):
            for scenario, expected in cases:
                with self.subTest(marker=marker, scenario=scenario):
                    rc, result, raw, actual = self.exercise(scenario, marker=marker)
                    self.assertTrue(result['serial_eof'])
                    self.assertEqual(actual, 0)
                    self.assertEqual(result['serial_sha256'], hashlib.sha256(raw).hexdigest())
                    self.assertEqual((rc, result['status'], result['reclamation']['status']),
                                     (expected, 'FAIL' if expected else 'PASS',
                                      'FAIL' if expected else 'PASS'))

    def test_clean_without_reclamation(self):
        rc,result,_,_=self.exercise('clean',False)
        self.assertEqual((rc,result['status']),(0,'PASS'))

    def test_terminal_negative_controls(self):
        for scenario in ('early_failure','late_failure','late_io_error','premature_nonzero',
                         'premature_zero','shutdown_nonzero','timeout','unknown_exit',
                         'post_quit_failure','post_quit_io','missing_eof'):
            with self.subTest(scenario=scenario):
                rc,result,raw,actual=self.exercise(scenario)
                self.assertEqual((rc,result['status']),(1,'FAIL'))
                self.assertIsNotNone(actual)  # synthetic cleanup was completed
                if scenario in ('late_failure','post_quit_failure'):
                    self.assertIn(b'_PROBE FAIL:',raw)
                self.assertEqual(result['serial_sha256'],hashlib.sha256(raw).hexdigest())


if __name__ == '__main__':
    unittest.main()
