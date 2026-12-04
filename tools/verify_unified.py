#!/usr/bin/env python3
"""Decode and verify historical paired evidence without launching guests."""
from __future__ import annotations
import hashlib
import json
import re
import struct
import time
from pathlib import Path
from doctor import ROOT
from check_elf import boot_profile,inspect_elf,symbol
from verify_smp import require, sha
from verify_unified_disk import verify_pair
from verify_domains import (CONTROL_MAGIC, CONTROL_WORDS, active_control_records,
                            diagnostics as decode_domain_diagnostics, parse_control,
                            progress_diagnostics as decode_progress_diagnostics,
                            retained_observation)
from build_unified import code_source_map

from verify_qemu_attestation import (PINNED_QEMU_COMMIT, PINNED_QEMU_PATCH_SHA256,
                                     PATCHED_QEMU_SOURCE_SHA256, attest_qemu)

CAPTURE_SYMBOLS = (
    ('UNIFIED_EVIDENCE', 4096),
    ('DYNAMIC_V13_EVIDENCE', 4096),
    ('RUNTIME_V13_EVIDENCE', 8192),
    ('UNIFIED_SERVICE_STAGE', 8),
    ('DOMAIN_TASK_EVIDENCE', 256),
    ('TASK_OVERRUN_EVIDENCE', 256),
    ('NETWORK_PIECE_EVIDENCE', 512),
    ('NETWORK_SETTLEMENT_EVIDENCE', 512),
    ('FILE_SERVICE_EVIDENCE', 512),
    ('TASK_VECTOR_EVIDENCE', 512),
    ('RUNTIME_LOOP_EVIDENCE', 512),
    ('DOMAIN_PUBLICATION_COST', 1024),
    ('DOMAIN_CONTROL_EVIDENCE', CONTROL_WORDS * 8),
    ('REPLAY_V13_EVIDENCE', 512),
    ('DOMAIN_PREPARATION_CONTEXT', 128),
    ('DOMAIN_PREPARATION_DETAIL', 256),
    ('DOMAIN_PREPARATION_PREFIX_DETAIL', 128),
    ('DOMAIN_PREPARATION_ENTRY_DETAIL', 128),
    ('DOMAIN_PREPARATION_REJECTIONS', 5184),
    ('DOMAIN_PREPARATION_SKIP_EVIDENCE', 2048),
)

# Optional diagnostics are retained as raw bytes, never an acceptance oracle.
# Unpublished or interrupted pages remain useful for independent inspection.
OPTIONAL_CAPTURE_SYMBOLS = {'APPLICATION_REQUEST_EVIDENCE': 6208,
                            'LOCAL_REQUEST_EVIDENCE': 2112,
                            'SESSION_ACTIVITY_EVIDENCE': 832,
                            'DISCOVERY_EVIDENCE': 512,
                            'REPLAY_QUIESCING_EVIDENCE': 512}

FINAL_DIAGNOSTIC_FIELDS = (
    'service_stage_word', 'task_evidence', 'tasks', 'overrun_evidence',
    'network_piece_evidence', 'network_settlement_evidence',
    'file_service_evidence', 'task_vector_evidence',
    'runtime_loop', 'runtime_loop_evidence',
    'application_requests', 'application_request_evidence',
    'local_requests', 'local_request_evidence',
    'session_activity', 'session_activity_evidence', 'progress_diagnostic_status',
    'discovery', 'discovery_evidence', 'replay_quiescing', 'replay_quiescing_evidence',
    'publication_cost', 'publication_cost_evidence',
    'control', 'replay', 'replay_evidence',
    'preparation_context', 'preparation_detail',
    'preparation_prefix_detail', 'preparation_entry_detail',
    'preparation_rejections', 'rejected_preparations',
    'preparation_skip_evidence', 'preparation_skips',
    'diagnostic_errors', 'final_parse_error',
)

LIVE_CAPTURE_SYMBOLS = frozenset((
    'UNIFIED_EVIDENCE', 'DYNAMIC_V13_EVIDENCE', 'RUNTIME_V13_EVIDENCE',
))

D8_DIAGNOSTIC_FILE = 'd8-service-batch-diagnostic.json'
D8_CONTROL_RECORD_WORDS = 640
D8_CONTROL_HEADER_WORDS = 512

def d8_control_location(data):
    """Resolve the optional diagnostic page without changing acceptance capture."""
    location = symbol(data, 'DOMAIN_CONTROL_EVIDENCE')
    require(location['size'] == CONTROL_WORDS * 8,
            'DOMAIN_CONTROL_EVIDENCE size differs')
    return location

def _service_batch(input_words, selected):
    """Decode the canonical D8 ABI3 payload selected by the native runtime."""
    if input_words[8:10] != (8, 1) or not 0 <= selected < input_words[15] <= 32:
        raise ValueError('invalid D8 native input identity')
    at = 64 + selected * 10
    length = input_words[at]
    payload = (input_words[at + 1].to_bytes(8, 'little')
               + input_words[at + 2].to_bytes(8, 'little'))
    if length != 3 or any(payload[length:]) \
            or int.from_bytes(payload[:2], 'little') != selected \
            or payload[2] not in (1, 2, 4, 8):
        raise ValueError('invalid D8 ServiceBatch candidate payload')
    return payload[2]

def stable_d8_records(first, second):
    """Return only identical, independently stable D8 records from two live reads."""
    expected = CONTROL_WORDS * 8
    require(len(first) == len(second) == expected,
            'live D8 control snapshot size differs')
    a = struct.unpack(f'<{CONTROL_WORDS}Q', first)
    b = struct.unpack(f'<{CONTROL_WORDS}Q', second)
    require(a[0] == b[0] == CONTROL_MAGIC and a[1] == b[1] == 1
            and a[2] == b[2] and a[2] > 0,
            'live D8 control snapshot identity differs')
    # Reuse the ordinary decoder's bounded slot filtering, then impose the
    # stronger double-read/identity/completion requirements needed here.
    active_a = {row['slot']: row for row in active_control_records(first)}
    active_b = {row['slot']: row for row in active_control_records(second)}
    rows = []
    states = {1: 'pending', 2: 'applied', 3: 'failed', 4: 'unknown'}
    for slot in sorted(active_a.keys() & active_b.keys()):
        at = D8_CONTROL_HEADER_WORDS + slot * D8_CONTROL_RECORD_WORDS
        ra = a[at:at + D8_CONTROL_RECORD_WORDS]
        rb = b[at:at + D8_CONTROL_RECORD_WORDS]
        if ra != rb or ra[639] & 1 or ra[0] == 0 or ra[0] != ra[1] \
                or ra[2:4] != (8, 1) or ra[7] != a[2] or ra[30] != 1 \
                or ra[14] not in states:
            continue
        if ra[14] == 2 and not (ra[13] > 0 and ra[19] == 1 and ra[15] == 0
                                and ra[28] >= ra[9] >= ra[8]):
            continue
        selected = ra[17]
        native_input = ra[32:544]
        try:
            batch = _service_batch(native_input, selected)
        except (IndexError, OverflowError, ValueError):
            continue
        rows.append({
            'slot': slot,
            'sequence': ra[0],
            'boot_epoch': ra[7],
            'target': [ra[4], ra[5]],
            'approved_version': ra[13],
            'executor_state': states[ra[14]],
            'executor_error': ra[15],
            'selected_candidate': selected,
            'service_batch': batch,
            'completed_ns': ra[28],
        })
    return rows

def _stable_d8_counters(first, second):
    """Reuse the full control decoder when both live headers agree."""
    try:
        a = parse_control(first)
        b = parse_control(second)
    except ValueError:
        return None
    if a is None or b is None or a['boot_epoch'] != b['boot_epoch']:
        return None
    counters = {
        'boot_epoch': a['boot_epoch'],
        'jobs': a['family_jobs'][8],
        'applied': a['family_applied'][8],
        'family_jobs': a['family_jobs'],
        'family_applied': a['family_applied'],
    }
    return counters if counters == {
        'boot_epoch': b['boot_epoch'],
        'jobs': b['family_jobs'][8],
        'applied': b['family_applied'][8],
        'family_jobs': b['family_jobs'],
        'family_applied': b['family_applied'],
    } else None

class D8ControlDiagnostics:
    """Best-effort development diagnostic with synchronous QMP perturbation."""
    def __init__(self, output, *, interval_seconds):
        require(0.1 <= interval_seconds <= 60,
                'D8 diagnostic interval must be between 0.1 and 60 seconds')
        self.output = Path(output)
        self.interval_seconds = float(interval_seconds)
        self.samples = 0
        self.nodes = []
        self.initialization_errors = []
        self.enabled = True

    def disable(self, error):
        self.enabled = False
        self.initialization_errors.append(type(error).__name__ + ': ' + str(error))

    def next_sample_at(self, completed_monotonic):
        return completed_monotonic + self.interval_seconds

    def _node(self, index):
        while len(self.nodes) <= index:
            self.nodes.append({'node': len(self.nodes) + 1, 'records': {},
                               'counters': [], 'errors': []})
        return self.nodes[index]

    def sample(self, guests, locations, *, elapsed_seconds):
        require(len(guests) == len(locations), 'D8 diagnostic guest/location mismatch')
        self.samples += 1
        for index, (guest, location) in enumerate(zip(guests, locations)):
            node = self._node(index)
            paths = [guest['folder'] / f'.d8-control-{self.samples:04d}-{part}.bin'
                     for part in ('a', 'b')]
            try:
                require(location['size'] == CONTROL_WORDS * 8,
                        'DOMAIN_CONTROL_EVIDENCE size differs')
                pages = []
                for path in paths:
                    guest['qmp'].execute('pmemsave', {
                        'val': location['pa'], 'size': location['size'],
                        'filename': str(path),
                    })
                    pages.append(path.read_bytes())
                counters = _stable_d8_counters(*pages)
                if counters is not None:
                    node['counters'].append({
                        'sample': self.samples,
                        'elapsed_seconds': elapsed_seconds,
                        **counters,
                    })
                for row in stable_d8_records(*pages):
                    key = str(row['sequence'])
                    old = node['records'].get(key)
                    row['first_observed_seconds'] = (old or {}).get(
                        'first_observed_seconds', elapsed_seconds)
                    row['last_observed_seconds'] = elapsed_seconds
                    row['stable_samples'] = (old or {}).get('stable_samples', 0) + 1
                    node['records'][key] = row
            except (OSError, ValueError, KeyError, TypeError, RuntimeError) as error:
                node['errors'].append({
                    'sample': self.samples,
                    'elapsed_seconds': elapsed_seconds,
                    'error': type(error).__name__ + ': ' + str(error),
                })
            finally:
                for path in paths:
                    try:
                        path.unlink()
                    except FileNotFoundError:
                        pass

    def document(self):
        nodes = []
        for node in self.nodes:
            nodes.append({
                'node': node['node'],
                'records': [node['records'][key]
                            for key in sorted(node['records'], key=int)],
                'counters': node['counters'],
                'errors': node['errors'],
            })
        return {
            'schema_version': 1,
            'kind': 'live-d8-service-batch-diagnostic',
            'acceptance_evidence': False,
            'development_only': True,
            'warning': ('Development-only synchronous QMP memory reads perturb host timing. '
                        'This file is not acceptance or physical-realtime evidence.'),
            'initialization_errors': self.initialization_errors,
            'sampling': {
                'enabled': self.enabled,
                'interval_seconds': self.interval_seconds,
                'samples': self.samples,
                'stops_vcpus': False,
                'reads_per_node_per_sample': 2,
            },
            'nodes': nodes,
        }

    def write(self):
        document = self.document()
        try:
            encoded = json.dumps(document, indent=2, allow_nan=False) + '\n'
        except (TypeError, ValueError, OverflowError) as error:
            document = {
                'schema_version': 1,
                'kind': 'live-d8-service-batch-diagnostic',
                'acceptance_evidence': False,
                'development_only': True,
                'warning': ('Development-only synchronous QMP memory reads perturb host timing. '
                            'This file is not acceptance or physical-realtime evidence.'),
                'initialization_errors': list(self.initialization_errors),
                'serialization_error': type(error).__name__ + ': ' + str(error),
                'sampling': {
                    'enabled': False,
                    'interval_seconds': self.interval_seconds,
                    'samples': self.samples,
                    'stops_vcpus': False,
                    'reads_per_node_per_sample': 2,
                },
                'nodes': [],
            }
            encoded = json.dumps(document, indent=2, allow_nan=False) + '\n'
        (self.output / D8_DIAGNOSTIC_FILE).write_text(encoded)
        return document

def initialize_d8_locations(diagnostic, image_data):
    """Best-effort opt-in setup; diagnostic symbol failures never fail the run."""
    try:
        return [d8_control_location(data) for data in image_data]
    except (ValueError, KeyError, TypeError) as error:
        diagnostic.disable(error)
        return None

def bind_build(path,elf,peer_elf,publics,package,expect):
    require(path is not None,'final acceptance requires --build-manifest')
    build=json.loads(path.read_text())
    require(build.get('schema_version')==1 and build.get('status')=='BUILT_NOT_RUN','invalid build manifest')
    require(build['code_source_map']==code_source_map(),'images were built from different source')
    require(build['builder_sha256']==sha(ROOT/'tools/build_unified.py'),'builder changed after image build')
    expected_fault=expect if expect in ('hang-once','no-stop-ack') else 'normal'
    require(build['profiles']['fault']==expected_fault and build['profiles']['leave']==(expect=='leave'),'build fault/profile differs from acceptance')
    expected_service_fault={
        'service-restart':'after-ready','service-restart-ready':'after-ready',
        'service-restart-reserve':'after-reserve','service-restart-start':'after-start',
        'service-restart-completion':'after-completion',
        'service-restart-result':'after-result-record',
    }.get(expect,'none')
    require(build['profiles'].get('service_fault','none')==expected_service_fault,'build service-fault profile differs from acceptance')
    expected_service_fault_nodes = (
        {'a': expected_service_fault, 'b': 'none'}
        if expected_service_fault != 'none' else {'a': 'none', 'b': 'none'}
    )
    require(build['profiles'].get('service_fault_nodes')==expected_service_fault_nodes,
            'build service-fault node scope differs from acceptance')
    require(build.get('own_private_key_only_verified') is True,'per-node key audit missing')
    require(publics is not None and len(publics)==2 and package is not None,'two public keys and task package required')
    for name,file in zip(('node-a.elf','node-b.elf','node-a.pub','node-b.pub','task.elf'),(elf,peer_elf,*publics,package)):
        require(build['artifacts'][name]['sha256']==sha(file) and build['artifacts'][name]['bytes']==file.stat().st_size,'build artifact differs: '+name)
    for i,name in enumerate(('a','b')):
        require(hashlib.sha256(publics[i].read_bytes()).hexdigest()==build['nodes'][name]['node_id'],'public key differs from built identity')
    if expect!='wrong-pin':
        require(build['nodes']['a']['peer_node_id']==build['nodes']['b']['node_id'] and build['nodes']['b']['peer_node_id']==build['nodes']['a']['node_id'],'build identities are not mutually pinned')
    return {'sha256':sha(path),'code_source_sha256':build['code_source_sha256'],'profiles':build['profiles']}

def profile(data):
    inspect_elf(data)
    require(boot_profile(data)['ram_mib']==1024,'unified image requires 1 GiB')
    locations={}
    for name,size in CAPTURE_SYMBOLS:
        location=symbol(data,name)
        require(location['size']==size,f'{name} size differs')
        locations[name]=location
    for name,size in OPTIONAL_CAPTURE_SYMBOLS.items():
        try:
            location=symbol(data,name)
        except ValueError:
            continue
        if location['size']==size:
            locations[name]=location
    return locations

def decode_final_diagnostics(bundle):
    """Decode a stopped snapshot without replacing its functional failure."""
    snapshot={}
    try:
        decode_domain_diagnostics(snapshot,bundle)
    except ValueError as error:
        snapshot['final_parse_error']=str(error)
    progress_errors=decode_progress_diagnostics(snapshot,bundle)
    if progress_errors:
        snapshot.setdefault('final_parse_error',str(progress_errors[0]))
    snapshot['control'] = None
    if 'DOMAIN_CONTROL_EVIDENCE' in bundle:
        try:
            unified = snapshot.get('unified_words') or []
            boot_epoch = unified[1] if len(unified) > 1 else None
            snapshot['control'] = parse_control(
                bundle['DOMAIN_CONTROL_EVIDENCE'], boot_epoch)
        except ValueError as error:
            snapshot.setdefault('diagnostic_errors', []).append({
                'field': 'control', 'error': str(error),
            })
            snapshot.setdefault('final_parse_error', str(error))
    retained=retained_observation(snapshot)
    return {key:retained.get(key) for key in FINAL_DIAGNOSTIC_FIELDS}

def record_final_diagnostics(output,bundles):
    decoded=[decode_final_diagnostics(bundle) for bundle in bundles]
    (output/'final-diagnostics.json').write_text(json.dumps(decoded,indent=2)+'\n')
    return decoded

def validate(serial,pages,cpu_counts,*,recover=False,expect='normal'):
    require(cpu_counts==[4,4],'four native cores per node required')
    service_restart = expect.startswith('service-restart')
    restart_boundary = {
        'service-restart':(11,0x212),'service-restart-ready':(11,0x212),
        'service-restart-reserve':(10,31),'service-restart-start':(10,2),
        'service-restart-completion':(10,3),'service-restart-result':(11,0x216),
    }.get(expect)
    observations=[]
    for text,bundle in zip(serial,pages):
        u=struct.unpack('<512Q',bundle['UNIFIED_EVIDENCE']);d=struct.unpack('<512Q',bundle['DYNAMIC_V13_EVIDENCE']);r=struct.unpack('<1024Q',bundle['RUNTIME_V13_EVIDENCE'])
        require(u[0]==0x435958554e493031 and u[1]>0 and u[15]==0 and 0<u[6]<=200,'invalid or truncated unified evidence')
        require(u[30]>0 and u[30]==u[31]+1,'invalid service generation/restart evidence')
        require(r[0]==0x43595852554e3133 and r[2]>0 and r[2]%2==0 and r[32]==u[1],'incomplete runtime publication or boot mismatch')
        require(u[2]>0 and u[4]>0 and u[5]>0,'EL0 and encrypted transport must execute')
        require(expect=='no-stop-ack' or (d[0]==0x43595844594e3133 and 2<=d[1]<=16),'missing dynamic 1→2→1')
        transitions=[d[16+i*16:32+i*16] for i in range(d[1])]
        if expect=='no-stop-ack':
            require(not transitions and re.search(rb'DYNAMIC_V13_RECONCILE a=\d+ b=4 c=\d+',text) is not None and r[6:8]==(2,13),'missing stop ACK must preserve old ownership and mark CPU2 suspect')
            require(r[46]>0 and r[47]<r[46],'fault did not withhold native stop ACK')
        else:require([t[4] for t in transitions[:2]]==[6,2],'wrong core allocation sequence')
        for i,t in enumerate(transitions):
            require(t[5]==t[4] and t[6]==15^t[5] and t[9]==63 and t[15]==u[1],'bad ownership/stop domains/boot binding')
            require(t[2]<=t[3]<=t[2]+200,'handoff deadline exceeded')
            if i: require(t[2]>=transitions[i-1][2]+1000,'core transition rate exceeded')
        require(r[28]>=4 and (r[19]>0 or expect=='no-stop-ack') and r[20]>0 and r[14]>0,'AI/business/isolation did not execute')
        require(r[17]==r[18]==r[38]==0,'runtime rejection or budget violation')
        require(r[4]>=1000 and all(v<=r[4]//100 for v in r[39:42]) and r[35]<=700 and all(v<=900 and v%100==0 for v in r[23:25]),'raw runtime cost exceeds prepaid capacity')
        expected_runtime_fault={'hang-once':1,'no-stop-ack':2}.get(expect,0)
        require(r[29]==expected_runtime_fault,'wrong runtime fault image')
        require(r[15]==int(expect=='hang-once'),'model fault was not contained exactly once')
        require(u[10]%100==0 and u[11]<=u[10]*r[4]//10000 and u[12]<=r[4]//100,'remote CPU execution exceeds predebit')
        events=[u[32+2*i] for i in range(min(u[6],200))]
        require(all(event in events for event in ((1,2,3,0x212) if recover else (1,2,3,0x211,0x212,0x219))),'missing TLS/BOUND/READY/close')
        require(not any(0xfe<=event<=0x108 or event>=0xf000 for event in events),'service reported failure')
        if expect=='leave':require(0x221 in events,'missing two-signature durable leave')
        restarted = u[30:32] == (2,1)
        if service_restart:
            restart=re.search(rb'(?m)^UNIFIED_SERVICE_RESTART boot=(\d+) generation=2\r?$',text)
            fault=(f'UNIFIED_EL0_FAULT generation=1 last_op={restart_boundary[0]} last_arg0={restart_boundary[1]} ').encode()
            if restarted:
                require(restart is not None and int(restart.group(1))==u[1],
                        'same-boot service restart evidence missing')
                require(u[13:15]==restart_boundary and u[22]==1 and fault in text[:restart.start()],
                        'real generation-1 EL0 fault boundary missing')
                # Counts span the complete boot, including earlier reconnects.
                # Only events after this generation's restart can certify its
                # new service entry, TLS authentication and peer READY.
                pending=iter((1,2,3,0x212));next_event=next(pending)
                for event in re.finditer(rb'(?m)^UNIFIED_SERVICE event=(\d+) arg1=\d+ arg2=\d+ ms=\d+\r?$',text[restart.end():]):
                    if int(event.group(1))==next_event:
                        next_event=next(pending,None)
                        if next_event is None:break
                require(next_event is None,'post-restart service did not authenticate and reconcile to READY')
            else:
                require(u[30:32]==(1,0) and restart is None and u[13:15]==(0,0) and u[22]==0
                        and b'UNIFIED_EL0_FAULT generation=' not in text,
                        'healthy peer unexpectedly faulted or restarted')
            require(all(events.count(event)>=(2 if restarted else 1) for event in (1,2))
                    and all(events.count(event)>=2 for event in (3,0x212)),
                    'service restart pair did not reconcile to READY')
        else:require(u[30:32]==(1,0),'unexpected service restart in this scenario')
        observations.append(dict(boot_epoch=u[1],service_generation=u[30],service_restarts=u[31],service_restarted=restarted,task_starts=u[8],task_finishes=u[9],events=events,transitions=[list(t) for t in transitions],business=list(r[19:23]),inferences=r[14]))
    if service_restart:
        require([o['service_restarted'] for o in observations]==[True,False],
                'service restart must fault node a exactly once while node b remains healthy')
    require(sorted(o['task_starts'] for o in observations)==([0,0] if recover else [0,1]) and sorted(o['task_finishes'] for o in observations)==([0,0] if recover else [0,1]),'pure task not uniquely executed')
    return observations

def validate_rejection(serial,pages,cpu_counts,expect):
    require(cpu_counts==[4,4],'four native cores per node required')
    observations=[]
    for text,bundle in zip(serial,pages):
        u=struct.unpack('<512Q',bundle['UNIFIED_EVIDENCE']);r=struct.unpack('<1024Q',bundle['RUNTIME_V13_EVIDENCE'])
        events=[u[32+2*i] for i in range(min(u[6],200))]
        require(u[0]==0x435958554e493031 and u[1]>0 and u[2]>0 and 0<u[6]<=200,'guest service did not run or trace truncated')
        require(u[15]==(4 if expect=='no-entropy' else 0) and set(events)<=({1,2} if expect=='no-entropy' else {1,2,4}) and {1,2}<=set(events),'unrelated service failure or uninitialized custody cannot prove intended rejection')
        require(all(v==0 for v in u[8:13]) and all(e not in events for e in (3,0x210,0x211,0x212,0x213,0x214)),'rejected peer acquired cluster/task authority')
        require(r[0]==0x43595852554e3133 and r[2]>0 and r[2]%2==0 and r[32]==u[1],'incomplete runtime publication or boot mismatch')
        require(r[14]>0 and r[20]>0 and r[15]==r[17]==r[18]==r[29]==r[38]==0,'local work did not survive network rejection')
        require(r[4]>=1000 and all(v<=r[4]//100 for v in r[39:42]) and r[35]<=700 and all(v<=900 and v%100==0 for v in r[23:25]),'raw runtime cost exceeds prepaid capacity')
        if expect=='no-entropy':require(b'UNIFIED_ISOLATED code=4' in text and u[4]==u[5]==0,'entropy failure did not isolate transport')
        else:require((u[4]>0 or u[5]>0) and 4 in events,'wrong-pin test never attempted and aborted TLS')
        observations.append(dict(boot_epoch=u[1],events=events,inferences=r[14],business_cpu3=r[20],task_starts=u[8]))
    return observations

def capture(guests,locations,label='',resume=False):
    if resume:
        # Mid-run progress observation must not pause/resume vCPUs. Only the
        # runtime page has a publication seqlock; U/D are diagnostic live reads.
        bundles=[]
        for guest,source in zip(guests,locations):
            location=source['RUNTIME_V13_EVIDENCE'];bundle={}
            def read(name,pa,size):
                path=guest['folder']/(label+name+'.bin')
                guest['qmp'].execute('pmemsave',{'val':pa,'size':size,'filename':str(path)})
                return path.read_bytes()
            for _ in range(50):
                a=struct.unpack('<Q',read('runtime-seq-before',location['pa']+16,8))[0]
                page=read('RUNTIME_V13_EVIDENCE',location['pa'],location['size'])
                b=struct.unpack('<Q',read('runtime-seq-after',location['pa']+16,8))[0]
                if a==b==struct.unpack_from('<Q',page,16)[0] and a>0 and a%2==0:
                    bundle['RUNTIME_V13_EVIDENCE']=page;break
                time.sleep(.001)
            else:raise ValueError('live runtime publication did not stabilize')
            for name,location in source.items():
                if name in LIVE_CAPTURE_SYMBOLS and name!='RUNTIME_V13_EVIDENCE':
                    bundle[name]=read(name,location['pa'],location['size'])
            bundles.append(bundle)
        return bundles
    bundles=[]
    for guest in guests:guest['qmp'].execute('stop')
    try:
        for guest,source in zip(guests,locations):
            bundle={}
            for name,location in source.items():
                path=guest['folder']/(label+name+'.bin')
                try:
                    guest['qmp'].execute('pmemsave',{'val':location['pa'],'size':location['size'],'filename':str(path)})
                    bundle[name]=path.read_bytes()
                except Exception as error:
                    if name not in OPTIONAL_CAPTURE_SYMBOLS:
                        raise
                    errors=guest.setdefault('optional_capture_errors',[])
                    errors.append({'symbol':name,'label':label,
                                   'error':type(error).__name__+': '+str(error)})
                    (guest['folder']/'optional-capture-errors.json').write_text(
                        json.dumps(errors,indent=2)+'\n')
            bundles.append(bundle)
    finally:
        if resume:
            for guest in guests:guest['qmp'].execute('cont')
    return bundles


def validate_offline_custody(before,after,publics,package_hash):
    require(len(before)==len(after)==2,'two offline custody disks required')
    for old,new in zip(before,after):
        require(new['uuid']==old['uuid'] and new['boot_epoch']==old['boot_epoch']+1,'offline custody reboot identity mismatch')
        require(new['cluster_records']==old['cluster_records'],'rejected network changed durable cluster history')
    proof=verify_pair(after,publics,package_hash=package_hash)
    require(proof['pure_task_done_verified'],'offline custody lost completed task result')
    return proof


if __name__ == "__main__":
    raise SystemExit("The paired QEMU runner belongs to the matching historical checkout.")
