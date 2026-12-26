"""PUBLIC three-process input/oracle rejection controls; synthetic data is not Guest evidence."""
from copy import deepcopy
from hashlib import sha256
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'tools'))
import native_owner_arena_fixture as arena
import native_owner_native_ci as ci
import native_owner_runtime_fixture as legacy
import v0303_linux_process_fixture as linux
from verify_ed25519 import signature as verify_signature
from tests.host import test_native_owner_runtime_fixture as runtime_tests


def packed(fields,row,changes):
    row={**dict(zip(fields,row,strict=True)),**changes}
    return struct.pack('<'+'Q'*len(fields),*(row[field] for field in fields))


def protected(**changes):
    return packed(linux.REPORT_FIELDS,(linux.REPORT_MAGIC,1,4,8,1,0,0,0,0,0,0,0),changes)


def capture(**changes):
    return packed(arena.FIELDS,(arena.MAGIC,1,3,3,7,7,8,9,10,0x1000,0x2000,0x3000,2,0,3,1),changes)


def runtime(**changes):
    return packed(ci.RUNTIME_FIELDS,(ci.RUNTIME_MAGIC,1,4,2,0,0,0,0,0,1,1,0,0,0,0,0),changes)


class ArenaFixtureTests(unittest.TestCase):
    def setUp(self):
        self.work=arena.ArenaWorkload()

    def catalog(self,directory):
        return runtime_tests.NativeOwnerRuntimeFixtureTests().catalog(directory)

    def test_group_domain_and_role_edges_are_distinct_from_legacy_two_slot(self):
        raw=arena.encode_manifest(bytes([7])*32)
        self.assertEqual((len(raw),raw[:8]),(256,b'CYXGRP01'))
        self.assertEqual(struct.unpack_from('<HHHH',raw,32),(3,1,16,8))
        self.assertEqual(struct.unpack_from('<7H',raw,80),(3,64,2048,128,64,128,8))
        self.assertEqual(struct.unpack_from('<QQQI',raw,96),(3*((256<<30)//4096),57,448*1024,3))
        rows=[struct.unpack_from('<BBBBIQHHH',raw,128+role*24) for role in range(5)]
        self.assertEqual(rows[:3],[(0,1,1,2,2,1,1,1,16),(1,1,1,1,4,1,1,1,16),(2,1,1,0,0,1,1,1,16)])
        self.assertEqual(rows[3:],[(3,0,0,0,0,0,0,0,0),(4,0,0,0,0,0,0,0,0)])
        self.assertTrue(all(raw[at]==0 for at in (*range(30,32),*range(94,96),*range(124,128),*range(248,256))))
        self.assertNotEqual(arena.LABEL,legacy.SIGNATURE_LABEL)
        for bad in (b'',bytes(32),bytes(31),bytes(33)):
            with self.subTest(digest=bad),self.assertRaises(ValueError):arena.encode_manifest(bad)

    def test_public_signature_authenticates_exact_group_bytes_and_rejects_legacy_domain(self):
        with tempfile.TemporaryDirectory() as directory:
            catalog=self.catalog(directory);receipt=arena.prepare(catalog)
            config=(catalog/'offline-config.bin').read_bytes();elf=(catalog/'linux-process.elf').read_bytes()
            raw=(catalog/'native-owner-runtime.bin').read_bytes();sig=(catalog/'native-owner-runtime.sig').read_bytes()
            body=sha256(config).digest()+sha256(elf).digest()+sha256(raw).digest()
            verify_signature(legacy.PUBLIC_KEY,arena.LABEL+body,sig)
            self.assertEqual(receipt,arena.receipt(config,elf,raw,sig))
            self.assertFalse(receipt['guest_execution']);self.assertFalse(receipt['production_authority'])
            for message in (legacy.SIGNATURE_LABEL+body,arena.LABEL+body[:-1]+bytes([body[-1]^1])):
                with self.assertRaises(ValueError):verify_signature(legacy.PUBLIC_KEY,message,sig)
            for offset in (0,32,80,104,128+3,152+4,176+2):
                mutated=bytearray(raw);mutated[offset]^=1
                with self.subTest(offset=offset),self.assertRaises(ValueError):
                    verify_signature(legacy.PUBLIC_KEY,arena.LABEL+body[:64]+sha256(mutated).digest(),sig)
            with self.assertRaises(ValueError):arena.prepare(catalog)
            self.assertEqual((catalog/'native-owner-runtime.bin').read_bytes(),raw)

    def test_changed_qualified_inputs_cannot_create_group_policy(self):
        for filename in ('offline-ed25519-pubkey.bin','offline-config.bin','linux-process.elf','linux-process.sig'):
            with self.subTest(filename=filename),tempfile.TemporaryDirectory() as directory:
                catalog=self.catalog(directory);path=catalog/filename
                raw=bytearray(path.read_bytes());raw[-1]^=1;path.write_bytes(raw)
                with self.assertRaises(ValueError):arena.prepare(catalog)
                self.assertFalse((catalog/'native-owner-runtime.bin').exists())

    def test_only_declared_vm_supply_changes_and_metadata_limit_is_fixed(self):
        before=bytearray(linux.native_fixture.TASK_GRANT);after=bytearray(self.work.task_grant())
        self.assertEqual(struct.unpack_from('<I',after,28),(56,))
        after[28:32]=before[28:32];self.assertEqual(after,before)
        self.assertEqual(struct.unpack_from('<Q',arena.encode_manifest(bytes([7])*32),112),(448*1024,))
        self.assertEqual(ci.workload_for('runtime-arena').case,'runtime-arena')
        self.assertEqual(set(self.work.extra_reports),{'arena','runtime','runtime-admission-diagnostic','runtime-wait-diagnostic','arena-progress-diagnostic',
                                                      'application-observation','application-cpu-observation'})

    def test_three_actual_roots_are_required_and_each_terminal_obligation_is_checked(self):
        base=self.work.verify_report(protected())
        result=self.work.verify_extra({'arena':capture(),'runtime':runtime()},base)
        self.assertEqual(result['arena']['peak_live_at_actual_role_entry'],3)
        mutations=({'published_processes':2},{'peak_live_at_actual_role_entry':2},{'entered_roles':3},
            {'retired_roles':3},{'successful_waits':1},{'exit_error_or':125},{'retired_processes':2},
            {'epoch':2},{'browser_pid':7},{'zygote_pid':8},{'renderer_pid':0},
            {'zygote_root':0x1000},{'renderer_root':0},{'renderer_root':0x3001},{'renderer_root':1<<48})
        for changes in mutations:
            with self.subTest(changes=changes),self.assertRaises(ValueError):
                self.work.verify_extra({'arena':capture(**changes),'runtime':runtime()},base)
        for changes in ({'state':3},{'launches':1},{'bytes_read':0},{'bytes_written':0},
                        {'live_ofd_refs':1},{'pending_waits':1},{'identity_rejects':1}):
            with self.subTest(changes=changes),self.assertRaises(ValueError):
                self.work.verify_extra({'arena':capture(),'runtime':runtime(**changes)},base)
        for captures in ({},{'arena':capture()},{'arena':capture()[:-8],'runtime':runtime()},
                         {'arena':capture(),'runtime':runtime()[:-8]},
                         {'arena':capture(),'runtime':runtime(),'extra':b''}):
            with self.subTest(keys=list(captures)),self.assertRaises(ValueError):self.work.verify_extra(captures,base)

    def test_early_root_or_child_failure_cannot_pass_and_observation_cannot_override_it(self):
        for changes in ({'state':3},{'task_id':0},{'generation':0},{'exit_code':9},
                        {'exit_code':125},{'vm_live_pages':1},{'reservations':1}):
            with self.subTest(changes=changes),self.assertRaises(ValueError):self.work.verify_report(protected(**changes))
        base=self.work.verify_report(protected())
        captures={'arena':capture(),'runtime':runtime(),'runtime-wait-diagnostic':b'bad',
                  'runtime-admission-diagnostic':b'bad'}
        self.work.verify_extra(captures,base)
        observations=self.work.observations(captures)
        self.assertFalse(observations['runtime_wait']['authoritative'])
        self.assertIn('decode_error',observations['runtime_wait'])
        captures['arena']=capture(entered_roles=3)
        with self.assertRaises(ValueError):self.work.verify_extra(captures,base)

    def test_progress_identity_cursor_and_optional_capture_never_change_verdict(self):
        words=[0]*73;words[:8]=[arena.PROGRESS_MAGIC,1,8,1,7,900,1,0];words[-1]=8
        words[8:24]=[1,7,2,3,289,1,4,2,11,(1<<64)-12,260,1,5,2,8,2]
        words[40:56]=[7,288,1,1,4,3,3,66,0,29,7,0x1234,0x96000006,0x1000,0xb200004000,800]
        raw=struct.pack('<73Q',*words);result=arena.decode_progress(raw)
        self.assertFalse(result['authoritative']);self.assertFalse(result['atomic_snapshot'])
        self.assertEqual(result['constructor']['phase_name'],'unknown')
        self.assertEqual(result['constructor']['phase_candidates'],
                         {'pre_import':'memory','ipc_import':'import_page'})
        self.assertEqual(result['constructor']['failure'],-12)
        self.assertEqual(result['constructor']['source_generation'],5)
        row=result['contexts'][1]
        self.assertEqual((row['actor_id'],row['context_generation'],row['process_generation']),(288,7,4))
        self.assertTrue(row['pending']['linux']);self.assertTrue(row['pending']['native_owner']);self.assertTrue(row['fault_retained'])
        self.assertEqual((row['last_x19'],row['last_pc']),(7,0x1234))
        self.assertFalse(result['contexts'][0]['recorded'])
        self.assertFalse(arena.decode_progress(bytes(arena.PROGRESS_BYTES))['recorded'])
        base=self.work.verify_report(protected());captures={'arena':capture(),'runtime':runtime()}
        expected=self.work.verify_extra(captures,base)
        for optional in (None,raw,b'bad',bytes(arena.PROGRESS_BYTES)):
            supplied=dict(captures)
            if optional is not None:supplied['arena-progress-diagnostic']=optional
            self.assertEqual(self.work.verify_extra(supplied,base),expected)
            self.assertFalse(self.work.observations(supplied)['arena_progress']['authoritative'])
            supplied['arena']=capture(entered_roles=3)
            with self.assertRaises(ValueError):self.work.verify_extra(supplied,base)
        for offset,value in ((0,0),(1,2),(2,9),(72,10),(3,3)):
            bad=words.copy();bad[offset]=value
            with self.subTest(offset=offset),self.assertRaises(ValueError):arena.decode_progress(struct.pack('<73Q',*bad))


    def test_signed_build_binds_only_the_summary_phase(self):
        # Synthetic metadata exercises the host interpretation; it is not Guest proof.
        import json
        raw_words=[0]*73
        raw_words[:8]=[arena.PROGRESS_MAGIC,1,8,0,1,900,1,0]
        raw_words[8:24]=[0,1,1,1,288,1,3,3,0,(1<<64)-12,4,0,1,1,1,1]
        raw_words[-1]=8
        raw=struct.pack('<73Q',*raw_words)
        signature=bytes(range(64));kernel=b'fixture'+signature
        digest=sha256(kernel).hexdigest()
        source={name:'a'*64 for name in ('tools/native_owner_native_ci.py','kernel/Cargo.toml',
                  'kernel/src/arch/aarch64/production/signed_business/task_services/native_runtime/arena.rs',
                  'tools/native_owner_arena_fixture.py')}
        manifest=json.dumps(source).encode()
        features=[arena.FEATURE]
        build={'features':features,'package_id':'synthetic','message_sha256':'b'*64}
        summary={'case':'runtime-arena','feature':arena.FEATURE,'status':'FAIL',
                 'source_commit':'c'*40,'source_tree':'d'*40,
                 'source_manifest_sha256':sha256(manifest).hexdigest(),
                 'builds':{'unsigned':{**build,'cfgs':[],'elf_sha256':'e'*64},
                           'signed':{**build,'cfgs':['cyxia_lifecycle_package_signature'],'elf_sha256':digest}}}
        location={'va':1,'pa':2,'size':arena.PROGRESS_BYTES}
        guest={'feature':arena.FEATURE,'guest_execution':True,'status':'FAIL',
               'kernel':{'sha256':digest,'bytes':len(kernel)},
               'judge_sha256':source['tools/native_owner_native_ci.py'],
               'extra_report_locations':{'arena-progress-diagnostic':location},
               'native_observations':{'arena_progress':arena.decode_progress(raw)}}
        with patch('elf64.decode',return_value={'segments':[{'type':1,'flags':2}]}), \
                patch.object(arena,'symbol',return_value=location):
            for ipc,expected in ((False,'admit'),(True,'memory')):
                s=deepcopy(summary);g=deepcopy(guest)
                if ipc:
                    for stage in ('signed','unsigned'):
                        s['builds'][stage]['features']=[arena.FEATURE,'v0303-native-ipc-trial']
                bound=arena.bind_progress_to_signed_build(raw,kernel,manifest,signature,s,g)
                self.assertEqual(bound['capture_status'],'BOUND_OBSERVATION')
                self.assertEqual(bound['phase_name'],expected)
                self.assertEqual(bound['failure_role'],'INACTIVE_FALLBACK')
                self.assertIsNone(bound['pending_abort_errno'])
                self.assertEqual(bound['returned_errno'],'UNKNOWN')
                self.assertFalse(bound['authoritative'])
                self.assertFalse(bound['causal_phase_proof'])
                self.assertEqual(g['native_observations'],guest['native_observations'])
                self.assertEqual(g['status'],'FAIL');self.assertEqual(s['status'],'FAIL')
            for phase,ipc,expected in ((5,False,'abort'),(5,True,'ready'),(6,True,'abort')):
                words=raw_words.copy();words[15]=phase
                updated=struct.pack('<73Q',*words);s=deepcopy(summary);g=deepcopy(guest)
                g['native_observations']['arena_progress']=arena.decode_progress(updated)
                if ipc:
                    for stage in ('signed','unsigned'):
                        s['builds'][stage]['features']=[arena.FEATURE,'v0303-native-ipc-trial']
                bound=arena.bind_progress_to_signed_build(updated,kernel,manifest,signature,s,g)
                self.assertEqual(bound['phase_name'],expected)
                self.assertEqual(bound['pending_abort_errno'],-12 if expected=='abort' else None)
                self.assertEqual(bound['returned_errno'],'UNKNOWN')
            for mode in ('raw','kernel','manifest','signature','missing-build','feature','guest-hash',
                         'location','capture','judge','capture-error','unsigned','cfg'):
                with self.subTest(mode=mode):
                    a,b,c,d,s,g=raw,kernel,manifest,signature,deepcopy(summary),deepcopy(guest)
                    if mode=='raw':a=raw[:-1]
                    elif mode=='kernel':b=kernel+b'!'
                    elif mode=='manifest':c=manifest+b' '
                    elif mode=='signature':d=signature[:-1]
                    elif mode=='missing-build':del s['builds']
                    elif mode=='feature':s['builds']['signed']['features']=['other']
                    elif mode=='guest-hash':g['kernel']['sha256']='0'*64
                    elif mode=='location':g['extra_report_locations']['arena-progress-diagnostic']['size']=0
                    elif mode=='capture':g['native_observations']['arena_progress']['constructor']['phase']=4
                    elif mode=='judge':g['judge_sha256']='0'*64
                    elif mode=='capture-error':g['native_observation_capture_errors']={'arena-progress-diagnostic':'read error'}
                    elif mode=='unsigned':s['builds']['unsigned']['elf_sha256']=digest
                    elif mode=='cfg':s['builds']['signed']['cfgs']=[]
                    bound=arena.bind_progress_to_signed_build(a,b,c,d,s,g)
                    self.assertEqual(bound['capture_status'],'UNBOUND')
                    self.assertEqual(bound['returned_errno'],'UNKNOWN')
                    self.assertFalse(bound['authoritative'])
                    self.assertEqual(s['status'],'FAIL');self.assertEqual(g['status'],'FAIL')

    def test_constructor_failure_is_pending_only_in_abort_and_never_proves_delivery(self):
        words=[0]*73;words[:8]=[arena.PROGRESS_MAGIC,1,8,0,1,900,1,0];words[-1]=8
        words[8:24]=[0,1,1,1,288,1,3,0,0,(1<<64)-12,3,0,1,1,1,1]
        for phase in range(8):
            for failure in (-12,-116):
                with self.subTest(phase=phase,failure=failure):
                    words[15]=phase;words[17]=failure%(1<<64)
                    result=arena.decode_progress(struct.pack('<73Q',*words))
                    row=result['constructor']
                    self.assertEqual(row['failure'],failure)
                    self.assertEqual(row['phase_name'],{0:'root',1:'install'}.get(phase,'unknown'))
                    self.assertEqual(row['failure_role'],
                        'INACTIVE_FALLBACK' if phase<5 else 'UNKNOWN')
                    self.assertIsNone(row['pending_abort_errno'])
                    if phase==5:
                        self.assertEqual(row['phase_candidates'],{'pre_import':'abort','ipc_import':'ready'})
                    if phase==6:
                        self.assertEqual(row['phase_candidates'],{'pre_import':'unknown','ipc_import':'abort'})
                    self.assertEqual(row['returned_errno'],'UNKNOWN')
                    self.assertTrue(row['custody']['reservation']);self.assertTrue(row['custody']['lease'])
                    self.assertFalse(result['authoritative'])

    def test_root_busy_and_abort_observations_cannot_create_a_final_errno_or_pass(self):
        words=[0]*73;words[:8]=[arena.PROGRESS_MAGIC,1,8,0,1,900,1,0];words[-1]=8
        words[8:24]=[0,1,1,1,288,1,3,0,0,(1<<64)-12,3,0,1,1,1,1]
        admission=struct.pack('<9Q',ci.ADMISSION_DIAGNOSTIC_MAGIC,3,258,1,0x200,4,5,0,800)
        base=self.work.verify_report(protected())
        captures={'arena':capture(),'runtime':runtime()}
        expected=self.work.verify_extra(captures,base)
        for phase in (0,5):
            with self.subTest(phase=phase):
                words[15]=phase
                supplied={**captures,'arena-progress-diagnostic':struct.pack('<73Q',*words),
                          'runtime-admission-diagnostic':admission}
                observed=self.work.observations(supplied)
                row=observed['arena_progress']['constructor']
                self.assertEqual((row['request_id'],row['failure']),(3,-12))
                self.assertEqual(row['phase_name'],'unknown' if phase==5 else 'root')
                self.assertIsNone(row['pending_abort_errno'])
                self.assertEqual(row['returned_errno'],'UNKNOWN')
                error=observed['runtime_admission_last_error']
                self.assertEqual((error['stage_name'],error['error_domain_name'],error['raw_error']),
                                 ('arena_root_prepare','CYXIA_SECURITY_MEMORY_ERROR',5))
                self.assertEqual(error['root_prepare_error_origin'],'UNKNOWN')
                self.assertNotIn('native_errno',error)
                self.assertFalse(observed['arena_progress']['authoritative']);self.assertFalse(error['authoritative'])
                self.assertEqual(self.work.verify_extra(supplied,base),expected)
                with self.assertRaises(ValueError):self.work.verify_report(protected(exit_code=125))
                supplied['arena']=capture(entered_roles=3)
                with self.assertRaises(ValueError):self.work.verify_extra(supplied,base)

    def test_compiled_static_graph_cannot_drop_third_role_calls_or_phases(self):
        calls=(29,29,59,29,63,260,94,29,172,173,222,226,226,29,260,215,93,29,29,173,25,226,222,215,215,64,93)
        words=[0xd2800013|(phase<<5) for phase in range(1,12)]
        for call in calls:words.extend((0xd2800008|(call<<5),0xd4000001))
        code=struct.pack('<'+'I'*len(words),*words)
        self.assertEqual(self.work.instruction_contract(code)['ordinary_processes'],3)
        for altered in (words[:-2],words[1:],words[:-2]+[0xd503201f,0xd4000001]):
            with self.assertRaises(ValueError):self.work.instruction_contract(struct.pack('<'+'I'*len(altered),*altered))

    def test_signed_input_validation_rejects_receipt_replay_and_absent_embedded_authority(self):
        # The tiny qualified ELF is a signature-binding seam. Real assembly
        # compilation/contract checking occurs in the separate prepare command.
        with tempfile.TemporaryDirectory() as directory:
            catalog=self.catalog(directory);native=arena.prepare(catalog)
            config=(catalog/'offline-config.bin').read_bytes();elf=(catalog/'linux-process.elf').read_bytes()
            binding=sha256(config).digest()+sha256(elf).digest();grant=self.work.task_grant()
            grant_sig=legacy.sign_scratch_fixture(Path(directory),linux.TASK_SERVICES_LABEL+binding+grant)
            (catalog/'business-task-services.bin').write_bytes(grant)
            (catalog/'business-task-services.sig').write_bytes(grant_sig)
            source_paths=(ROOT/'tools/v0303_linux_process_fixture.py',self.work.source,
                ROOT/'crates/kernel-core/src/security/startup_catalog_v0199/profile.rs',
                ROOT/'crates/kernel-core/src/security/network/tls_deadline.rs',
                ROOT/'tools/v020_task_vm_fixture.py',ROOT/'tools/fixtures/v020-task-vm.S',*self.work.extra_sources)
            prepared={'kind':self.work.input_kind,'feature':arena.FEATURE,'production_authority':False,'guest_execution':False,
                'source_sha256':{str(path.relative_to(ROOT)):sha256(path.read_bytes()).hexdigest() for path in source_paths},
                'outputs':{'catalog/'+path.name:linux.identity(path) for path in catalog.iterdir()},
                'task_service_supply':linux.task_service_supply(self.work.case,grant,binding,grant_sig),
                'native_inputs':native,'workload_contract':{'tiny-elf-seam':True}}
            kernel=b''.join((catalog/name).read_bytes() for name in
                ('business-task-services.bin','business-task-services.sig','native-owner-runtime.bin','native-owner-runtime.sig'))
            with patch.object(self.work,'contract',return_value={'tiny-elf-seam':True}):
                self.work.validate_inputs(catalog,prepared,kernel)
                for changes in ({'feature':'v0303-native-owner-trial'},{'guest_execution':True},{'native_inputs':{}},
                                {'task_service_supply':{}},{'source_sha256':{}},{'outputs':{}},{'workload_contract':{}}):
                    with self.subTest(changes=list(changes)),self.assertRaises(ValueError):
                        self.work.validate_inputs(catalog,{**prepared,**changes},kernel)
                with self.assertRaises(ValueError):self.work.validate_inputs(catalog,prepared,kernel[:-64])


if __name__=='__main__':unittest.main()
