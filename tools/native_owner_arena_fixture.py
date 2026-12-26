"""PUBLIC finite Browser -> Zygote -> Renderer input and independent oracle.

CYXGRP01 is a separate signature domain. This is a three ordinary process
regression, never a Chromium-capacity, normal-browser or production claim.
"""
from hashlib import sha256
import json
from pathlib import Path
import struct
import tempfile
import native_owner_runtime_fixture as runtime_input
import v0303_linux_process_fixture as process_fixture
from elf64 import require, symbol
from verify_ed25519 import signature as verify_signature
from native_owner_native_ci import APPLICATION_REPORTS, NativeWorkload, DRIVER, ROOT, RUNTIME_FIELDS, RUNTIME_MAGIC

FEATURE='v0303-group-arena-trial'
LABEL=b'CYX/STARTUP-NATIVE-GROUP-TRIAL/v1'
MAGIC=0x4359584152454e31
FIELDS=('magic','version','published_processes','peak_live_at_actual_role_entry','entered_roles','retired_roles',
        'browser_pid','zygote_pid','renderer_pid','browser_root','zygote_root','renderer_root',
        'successful_waits','exit_error_or','retired_processes','epoch')
SOURCE=ROOT/'tools/fixtures/v0303-native-arena.S'
# Two managed image/stack sets consume 48 canonical data pages; three owned
# pages and the peak private anonymous set fit the exact 57-page shared grant.
VM_PAGES=56
PROGRESS_MAGIC=0x4359584152504731
PROGRESS_BYTES=584
PROGRESS_CONTEXT_FIELDS=('context_generation','actor_id','actor_generation','process_slot','process_generation',
    'context_phase','process_phase','flags','wait_kind','last_x8','last_x19','last_pc','last_esr','last_far','fault_root','at_ns')
PROGRESS_CONSTRUCTION_FIELDS=('caller_slot','caller_generation','process_slot','process_generation','actor_id','actor_generation',
    'request_id','phase','page','failure','flags','source_slot','source_generation','destination_slot','destination_generation','context_slot')

def decode_progress(raw):
    """Observe retained arena state without treating a sampled row as authority.

    Context and constructor samples have distinct times. The last nonempty
    stopped Context is retained while Linux/endpoint continuations own it;
    user registers are diagnostic inputs, never trusted role declarations.
    The constructor's failure slot starts as a fallback before Root. Only
    Abort uses it as a pending error after rollback; no sample proves that
    cleanup finished or an endpoint response delivered that errno.
    """
    require(len(raw)==PROGRESS_BYTES,'unexpected arena progress diagnostic extent')
    values=struct.unpack('<73Q',raw)
    result={'recorded':any(values),'authoritative':False,'atomic_snapshot':False,
        'static_bytes':PROGRESS_BYTES,'selection':'LAST_OBSERVED_ARENA_CONTEXT_AND_CONSTRUCTOR'}
    if not any(values):return result
    require(values[0]==PROGRESS_MAGIC and values[1]==1,'unrecognized arena progress diagnostic header')
    require(values[2]==values[-1] and values[2]%2==0,'arena progress sampled an incomplete update')
    require(values[3]<3,'invalid arena progress selected slot')
    result.update(sequence=values[2],last_context_slot=values[3],last_context_generation=values[4],
                  at_ns=values[5],constructor_present=bool(values[6]),reserved_header=values[7])
    if values[6]:
        row=dict(zip(PROGRESS_CONSTRUCTION_FIELDS,values[8:24],strict=True))
        if row['failure']>=1<<63:row['failure']-=1<<64
        # Version 1 was emitted both before and after feature-gated ImportPage.
        # A capture by itself cannot distinguish the two producer layouts.
        layouts={
            'pre_import':('root','install','memory','admit','ready','abort'),
            'ipc_import':('root','install','import_page','memory','admit','ready','abort'),
        }
        candidates={name:phases[row['phase']] if row['phase']<len(phases) else 'unknown'
            for name,phases in layouts.items()}
        row['phase_candidates']=candidates
        names=set(candidates.values())
        row['phase_name']=next(iter(names)) if len(names)==1 else 'unknown'
        roles={'PENDING_ABORT_RETURN' if name=='abort' else
            'UNKNOWN' if name=='unknown' else 'INACTIVE_FALLBACK' for name in names}
        row['failure_role']=next(iter(roles)) if len(roles)==1 else 'UNKNOWN'
        row['pending_abort_errno']=row['failure'] if row['failure_role']=='PENDING_ABORT_RETURN' else None
        row['returned_errno']='UNKNOWN'
        row['custody']={name:bool(row['flags']&(1<<bit)) for bit,name in enumerate(
            ('reservation','lease','prepared','registration','charge','pending_d02','admission','receipt','fork'))}
        row['unknown_flags']=row['flags']&~511
        result['constructor']=row
    phases={0:'vacant',1:'reserved',2:'prepared',3:'live',4:'closing',5:'zombie'}
    result['contexts']=[]
    for index in range(3):
        row=dict(zip(PROGRESS_CONTEXT_FIELDS,values[24+index*16:40+index*16],strict=True))
        row.update(slot=index,recorded=row['context_generation']!=0)
        if row['recorded']:
            row['context_phase_name']=phases.get(row['context_phase'],'unknown')
            row['process_phase_name']=phases.get(row['process_phase'],'unknown')
            row['wait_name']={0:'none',1:'futex',2:'pipe',3:'legacy_child',4:'arena_child',5:'ppoll'}.get(row['wait_kind'],'unknown')
            row['pending']={name:bool(row['flags']&(1<<bit)) for bit,name in enumerate(
                ('loaned','linux','exit','forced_exit','signal_resume','signal_stopped','native_owner','pipe_operation','wake_result'))}
            row['unknown_flags']=row['flags']&~511
            row['fault_retained']=row['fault_root']!=0
        result['contexts'].append(row)
    return result

def bind_progress_to_signed_build(raw, kernel, source_manifest, lifecycle_signature, summary, guest):
    """Summary-only interpretation of the existing stopped observation.

    Only the outer checked-build driver has the actual compiler feature list.
    A bare capture or standalone guest receipt must retain layout ambiguity.
    Binding failure is diagnostic absence, never a new guest verdict.
    """
    result={'authoritative':False,'causal_phase_proof':False,
            'capture_status':'UNBOUND','returned_errno':'UNKNOWN'}
    try:
        require(summary['case']=='runtime-arena' and summary['feature']==FEATURE
                and guest['feature']==FEATURE and guest['guest_execution'] is True,
                'not an executed arena trial')
        before,after=summary['builds']['unsigned'],summary['builds']['signed']
        features=after['features']
        require(isinstance(features,list) and all(isinstance(f,str) for f in features)
                and len(features)==len(set(features)) and FEATURE in features
                and before['features']==features and before['package_id']==after['package_id']
                and before['message_sha256']==after['message_sha256'],
                'missing matching checked-build feature identity')
        require('cyxia_lifecycle_package_signature' in after['cfgs']
                and 'cyxia_lifecycle_package_signature' not in before['cfgs']
                and len(lifecycle_signature)==64 and lifecycle_signature in kernel,
                'missing actual signed build binding')
        elf_sha=sha256(kernel).hexdigest()
        require(after['elf_sha256']==elf_sha==guest['kernel']['sha256']
                and before['elf_sha256']!=elf_sha and guest['kernel']['bytes']==len(kernel),
                'guest belongs to another ELF')
        manifest_sha=sha256(source_manifest).hexdigest()
        require(manifest_sha==summary['source_manifest_sha256'],
                'source manifest differs from checked build')
        source=json.loads(source_manifest)
        require(guest['judge_sha256']==source['tools/native_owner_native_ci.py'],
                'guest judge differs from source manifest')
        for name in ('kernel/Cargo.toml',
                     'kernel/src/arch/aarch64/production/signed_business/task_services/native_runtime/arena.rs',
                     'tools/native_owner_arena_fixture.py'):
            digest=source[name]
            require(isinstance(digest,str) and len(digest)==64
                    and all(c in '0123456789abcdef' for c in digest),
                    'source layout identity absent')
        for name in ('source_commit','source_tree'):
            digest=summary[name]
            require(isinstance(digest,str) and len(digest)==40
                    and all(c in '0123456789abcdef' for c in digest),
                    'source identity absent')
        require('arena-progress-diagnostic' not in guest.get('native_observation_capture_errors',{}),
                'arena stopped observation unavailable')
        from elf64 import decode
        loads=[segment for segment in decode(kernel)['segments']
               if segment['type']==1 and segment['flags']&2]
        location=symbol(kernel,'V0303_NATIVE_ARENA_PROGRESS_DIAGNOSTIC',loads)
        require(location['size']==PROGRESS_BYTES
                and location==guest['extra_report_locations']['arena-progress-diagnostic'],
                'arena observation not bound to this ELF')
        observation=decode_progress(raw)
        require(observation==guest['native_observations']['arena_progress'],
                'arena raw capture differs from guest observation')
        row=observation['constructor']
        layout='ipc_import' if 'v0303-native-ipc-trial' in features else 'pre_import'
        phase=row['phase_candidates'][layout]
        require(phase!='unknown','constructor phase outside signed layout')
        result.update(capture_status='BOUND_OBSERVATION',elf_sha256=elf_sha,
            raw_sha256=sha256(raw).hexdigest(),source_manifest_sha256=manifest_sha,
            source_commit=summary['source_commit'],source_tree=summary['source_tree'],
            signed_features=features,location=location,layout=layout,phase=row['phase'],
            phase_name=phase,request_id=row['request_id'],actor_id=row['actor_id'],
            actor_generation=row['actor_generation'],sequence=observation['sequence'],
            at_ns=observation['at_ns'],failure_role='PENDING_ABORT_RETURN' if phase=='abort'
            else 'INACTIVE_FALLBACK',pending_abort_errno=row['failure'] if phase=='abort' else None)
    except (ValueError,KeyError,TypeError,AttributeError,struct.error):
        return result
    return result


def encode_manifest(elf_digest):
    require(len(elf_digest)==32 and elf_digest!=bytes(32),'invalid group ELF digest')
    raw=bytearray(256);raw[:8]=b'CYXGRP01'
    struct.pack_into('<HHIQIHHHHHHQ',raw,8,1,256,1,1,0,5,0,3,1,16,8,1)
    raw[48:80]=elf_digest
    struct.pack_into('<7H',raw,80,3,64,2048,128,64,128,8)
    struct.pack_into('<QQQI',raw,96,3*((256<<30)//4096),VM_PAGES+1,448*1024,3)
    for role in range(5):
        at=128+role*24;raw[at]=role
        if role<3:
            modes=(2,1,0)[role];children=(2,4,0)[role]
            struct.pack_into('<BBBBIQHHH',raw,at,role,1,1,modes,children,1,1,1,16)
    return bytes(raw)

def prepare(catalog):
    catalog=Path(catalog)
    outputs=[catalog/'native-owner-runtime.bin',catalog/'native-owner-runtime.sig']
    require(not any(p.exists() or p.is_symlink() for p in outputs),'group runtime inputs already exist')
    require((catalog/'offline-ed25519-pubkey.bin').read_bytes()==runtime_input.PUBLIC_KEY,'PUBLIC key required')
    config=(catalog/'offline-config.bin').read_bytes();elf=(catalog/'linux-process.elf').read_bytes()
    verify_signature(runtime_input.PUBLIC_KEY,runtime_input.LABEL+config[:-64],config[-64:])
    config_digest,elf_digest=sha256(config).digest(),sha256(elf).digest()
    verify_signature(runtime_input.PUBLIC_KEY,runtime_input.LINUX_LABEL+config_digest+elf_digest,(catalog/'linux-process.sig').read_bytes())
    runtime_input.check_static_elf(elf)
    manifest=encode_manifest(elf_digest);message=LABEL+config_digest+elf_digest+sha256(manifest).digest()
    with tempfile.TemporaryDirectory(prefix='cyx-public-arena-sign-') as temporary:
        signature=runtime_input.sign_scratch_fixture(Path(temporary),message)
    verify_signature(runtime_input.PUBLIC_KEY,message,signature)
    for path,data in zip(outputs,(manifest,signature),strict=True):
        with path.open('xb') as stream:stream.write(data)
    return receipt(config,elf,manifest,signature)

def receipt(config,elf,manifest,signature):
    config_digest,elf_digest=sha256(config).digest(),sha256(elf).digest()
    message=LABEL+config_digest+elf_digest+sha256(manifest).digest()
    return {'schema_version':1,'kind':'ISOLATED_NATIVE_GROUP_RUNTIME_INPUT','feature':FEATURE,
        'guest_execution':False,'production_authority':False,'test_signing_key':'PUBLIC_RFC8032_SECTION_7_1_TEST_VECTOR_1',
        'policy_sha256':config_digest.hex(),'elf_sha256':elf_digest.hex(),'manifest_sha256':sha256(manifest).hexdigest(),
        'manifest_bytes':256,'signature_sha256':sha256(signature).hexdigest(),'signed_message_sha256':sha256(message).hexdigest(),
        'limits':{'processes':3,'contexts':3,'threads_per_process':1,'fds_per_process':16,'shared_ofds':32,
                  'physical_pages':VM_PAGES+1,'table_pages':128,'sparse_pages':2048,'regions':64},
        'roles':[{'role':role,'children':children,'mode':mode,'memory_owner':True} for role,children,mode in
                 [('browser',['zygote'],'exec'),('zygote',['renderer'],'fork'),('renderer',[],'none')]]}

class ArenaWorkload(NativeWorkload):
    optional_observation_reports=NativeWorkload.optional_observation_reports|frozenset(('arena-progress-diagnostic',))
    def __init__(self,*,target_sdk=None,cxx_sources=None):
        self.case='runtime-arena';self.feature=FEATURE;self.source=SOURCE
        self.target_sdk,self.cxx_sources=target_sdk,cxx_sources
        self.extra_sources=(*NativeWorkload.extra_sources,Path(__file__).resolve(),
            ROOT/'crates/kernel-core/src/security/startup_catalog_v0199/native_owner/group_policy.rs')
        self.extra_reports={'arena':('V0303_NATIVE_ARENA_REPORT',128),
            'runtime':('V0303_NATIVE_RUNTIME_REPORT',128),
            'arena-progress-diagnostic':('V0303_NATIVE_ARENA_PROGRESS_DIAGNOSTIC',PROGRESS_BYTES),
            'runtime-admission-diagnostic':('V0303_NATIVE_RUNTIME_ADMISSION_DIAGNOSTIC',72),
            'runtime-wait-diagnostic':('V0303_NATIVE_RUNTIME_WAIT_DIAGNOSTIC',256),
            **APPLICATION_REPORTS}
        self.profile={};self.phases=11
    def observations(self,captures):
        result=super().observations(captures)
        try:progress=decode_progress(captures.get('arena-progress-diagnostic',b''))
        except ValueError as error:progress={'authoritative':False,'decode_error':str(error)}
        result['arena_progress']=progress
        return result
    def task_grant(self):
        grant=bytearray(process_fixture.native_fixture.TASK_GRANT)
        struct.pack_into('<I',grant,28,VM_PAGES)
        return bytes(grant)
    def prepare_catalog(self,catalog):return prepare(catalog)
    def instruction_contract(self,code):
        require(code and len(code)%4==0,'bad arena code extent')
        words=struct.unpack('<'+'I'*(len(code)//4),code);calls=[]
        for index,word in enumerate(words):
            if word==0xd4000001:
                require(index>0 and words[index-1]&0xffe0001f==0xd2800008,'SVC must follow MOVZ x8')
                calls.append((words[index-1]>>5)&0xffff)
        expected=(29,29,59,29,63,260,94,29,172,173,222,226,226,29,260,215,93,29,29,173,25,226,222,215,215,64,93)
        require(tuple(calls)==expected,'arena compiled syscall graph changed')
        phases=[(word>>5)&0xffff for word in words if word&0xffe0001f==0xd2800013]
        require(phases==list(range(1,12)),'arena assertion phases changed')
        return {'case':self.case,'compiled_success_svc_numbers':calls,'compiled_success_sha256':sha256(code).hexdigest(),
            'assertion_phases':phases,'ordinary_processes':3,'independent_address_spaces':3,
            'derivation':['browser:exec:zygote','zygote:fork:renderer'],
            'checks':['actual third-role entry while three roots live','exact parent wait4',
                'private inherited anonymous page','child mmap/mprotect/munmap','shared pipe OFD','FD whitelist'],
            'normal_chromium_capacity':False,'call_semantics':'STATIC_BRANCH_GRAPH_NOT_DYNAMIC_COUNT'}

    def validate_inputs(self,catalog,prepared,kernel):
        catalog=Path(catalog)
        require(prepared.get('feature')==self.feature
                and prepared.get('kind')==self.input_kind
                and prepared.get('production_authority') is False
                and prepared.get('guest_execution') is False,
                'prepared arena trial has wrong feature or authority')
        expected_sources={str(path.relative_to(ROOT)) for path in (
            ROOT/'tools/v0303_linux_process_fixture.py',self.source,
            ROOT/'crates/kernel-core/src/security/startup_catalog_v0199/profile.rs',
            ROOT/'crates/kernel-core/src/security/network/tls_deadline.rs',
            ROOT/'tools/v020_task_vm_fixture.py',ROOT/'tools/fixtures/v020-task-vm.S',
            *self.extra_sources)}
        require(set(prepared['source_sha256'])==expected_sources,'arena preparation source set changed')
        for name in expected_sources:
            require(prepared['source_sha256'][name]==sha256((ROOT/name).read_bytes()).hexdigest(),
                    'arena preparation source changed: '+name)
        expected_outputs={'catalog/'+path.name for path in catalog.iterdir()
                          if path.is_file() and path.name!='lifecycle-packages.sig'}
        require(set(prepared['outputs'])==expected_outputs,'arena prepared file set changed')
        for name in expected_outputs:
            require(prepared['outputs'][name]==process_fixture.identity(catalog/name[8:]),
                    'arena prepared catalog changed: '+name)
        require((catalog/'offline-ed25519-pubkey.bin').read_bytes()==runtime_input.PUBLIC_KEY,
                'arena trust anchor is not the PUBLIC test key')
        config=(catalog/'offline-config.bin').read_bytes()
        elf=(catalog/'linux-process.elf').read_bytes()
        manifest=(catalog/'native-owner-runtime.bin').read_bytes()
        signature=(catalog/'native-owner-runtime.sig').read_bytes()
        config_digest,elf_digest=sha256(config).digest(),sha256(elf).digest()
        verify_signature(runtime_input.PUBLIC_KEY,runtime_input.LABEL+config[:-64],config[-64:])
        verify_signature(runtime_input.PUBLIC_KEY,runtime_input.LINUX_LABEL+config_digest+elf_digest,
                         (catalog/'linux-process.sig').read_bytes())
        grant=(catalog/'business-task-services.bin').read_bytes()
        grant_signature=(catalog/'business-task-services.sig').read_bytes()
        binding=config_digest+elf_digest
        require(grant==self.task_grant(),'arena signed task-service supply differs from its finite declaration')
        verify_signature(runtime_input.PUBLIC_KEY,
                         process_fixture.TASK_SERVICES_LABEL+binding+grant,grant_signature)
        require(prepared.get('task_service_supply')==process_fixture.task_service_supply(
                    self.case,grant,binding,grant_signature),'arena supply receipt differs from signed grant')
        require(grant in kernel and grant_signature in kernel,'kernel lacks exact arena grant/signature')
        require(manifest==encode_manifest(elf_digest),'arena group manifest differs from its finite role graph')
        verify_signature(runtime_input.PUBLIC_KEY,
                         LABEL+config_digest+elf_digest+sha256(manifest).digest(),signature)
        require(manifest in kernel and signature in kernel,'kernel lacks exact group manifest/signature')
        require(prepared.get('native_inputs')==receipt(config,elf,manifest,signature),
                'arena native receipt differs from actual signed bytes')
        from elf64 import decode
        require(prepared.get('workload_contract')==self.contract(elf,decode(elf)),
                'arena workload contract differs from actual static ELF')

    def verify_report(self,raw):
        require(len(raw)==process_fixture.REPORT_BYTES,'incomplete arena root report')
        row=dict(zip(process_fixture.REPORT_FIELDS,struct.unpack('<12Q',raw),strict=True))
        require(row['magic']==process_fixture.REPORT_MAGIC and row['version']==1,
                'unrecognized arena root report')
        require(row['state']==4 and row['task_id']!=0 and row['generation']!=0,
                'arena Group has not completed physical retirement')
        require(row['exit_code']==0,'arena EL0 assertion or conservative close: '+str(row['exit_code']))
        require(row['vm_live_pages']==row['reservations']==0,'arena root retains VM obligations')
        # Child Linux decoders preserve their own state. The root report is
        # published once, only after every ordinary-process row retired; the
        # separate actual-entry/retirement report supplies the three-role proof.
        return {'status':'PASS',**row}

    def verify_extra(self,captures,protected):
        require(protected.get('status')=='PASS' and protected.get('state')==4,
                'arena reports require the retired root snapshot')
        require(set(captures)-self.optional_observation_reports
                ==set(self.extra_reports)-self.optional_observation_reports,
                'arena report set changed')
        require(len(captures['arena'])==128,'incomplete three-process report')
        row=dict(zip(FIELDS,struct.unpack('<16Q',captures['arena']),strict=True))
        expected={'magic':MAGIC,'version':1,'published_processes':3,'peak_live_at_actual_role_entry':3,
                  'entered_roles':7,'retired_roles':7,'successful_waits':2,'exit_error_or':0,
                  'retired_processes':3,'epoch':protected['generation'],'browser_pid':protected['task_id']}
        require(all(row[name]==value for name,value in expected.items()),
                'three ordinary roles did not enter, wait and physically retire exactly once')
        pids=[row[name+'_pid'] for name in ('browser','zygote','renderer')]
        roots=[row[name+'_root'] for name in ('browser','zygote','renderer')]
        require(all(pids) and len(set(pids))==3,'ordinary process identities were reused or absent')
        require(all(root!=0 and root%4096==0 and root<(1<<48) for root in roots)
                and len(set(roots))==3,'actual ordinary processes did not use three independent roots')
        require(len(captures['runtime'])==128,'incomplete arena runtime report')
        runtime=dict(zip(RUNTIME_FIELDS,struct.unpack('<16Q',captures['runtime']),strict=True))
        expected_runtime={'magic':RUNTIME_MAGIC,'version':1,'state':4,'launches':2,'clones':0,'execs':0,
                          'futex_waits':0,'futex_woken':0,'bytes_read':1,'bytes_written':1,
                          'live_ofd_refs':0,'pending_waits':0,'clear_tid_stores':0,'identity_rejects':0}
        require(all(runtime[name]==value for name,value in expected_runtime.items()),
                'arena native FD/custody lifecycle differs from the signed program')
        return {'arena':{'status':'PASS',**row},'runtime':{'status':'PASS',**runtime}}
