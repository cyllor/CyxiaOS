#!/usr/bin/env python3
"""Validate V0.30.3 preparation metadata; never approve G1 or emit a runtime verdict.

Exit 0: preparation inputs are consistent, even when the formal gate is NOT_READY.
Exit 2: malformed/inconsistent inputs or an inadmissible evidence claim.
Exit 3: the validator's synthetic positive/negative self-test disagrees with expectations.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
from pathlib import Path
import re
import sys
import tempfile

HERE = Path(__file__).resolve().parent
PROOF_CLASSES = {'STATIC_EL1', 'MODEL_CHECK', 'RUNTIME_QEMU', 'ARCH_A53'}
EXPECTED_FAMILIES = {f'G1-IF-{i:02}' for i in range(1, 10)}
REQUIRED_GAPS = {'semantic_fields', 'authority', 'lifecycle_and_linearization',
                 'encoding_and_compatibility', 'finite_capacity',
                 'positive_negative_vectors', 'independent_oracle',
                 'migration_and_retirement'}
SHA256 = re.compile(r'^[0-9a-f]{64}$')
GIT_SHA = re.compile(r'^[0-9a-f]{40}$')


def digest_bytes(data):
    return hashlib.sha256(data).hexdigest()


def digest_file(path):
    return digest_bytes(Path(path).read_bytes())


def canonical_digest(value):
    return digest_bytes(json.dumps(value, ensure_ascii=False, sort_keys=True,
                                   separators=(',', ':')).encode('utf-8'))


def load(path):
    return json.loads(Path(path).read_text(encoding='utf-8'))


def nonempty(value):
    return isinstance(value, str) and bool(value.strip())


def is_hash(value):
    return isinstance(value, str) and bool(SHA256.fullmatch(value)) and value != '0' * 64


def safe_path(root, relative):
    if not nonempty(relative):
        return None
    p = Path(relative)
    if p.is_absolute() or '..' in p.parts:
        return None
    candidate = (root / p).resolve()
    try:
        candidate.relative_to(root.resolve())
    except ValueError:
        return None
    return candidate


def validate_catalog(register, inventory, candidates, input_hashes):
    errors = []
    def require(ok, code, detail):
        if not ok:
            errors.append({'code': code, 'detail': detail})

    require(register.get('artifact_kind') == 'g1_preparation_register_not_runtime_schema',
            'REGISTER_KIND_INVALID', 'Only the preparation-register format is accepted.')
    require(register.get('design_status') == 'Proposed', 'REGISTER_STATUS_INVALID',
            'This tool cannot promote the preparation register.')
    source_commit=register.get('source_commit')
    require(isinstance(source_commit,str) and bool(GIT_SHA.fullmatch(source_commit))
            and source_commit==inventory.get('source_commit'),
            'REGISTER_SOURCE_COMMIT_INVALID','Register and inherited source must name the same fixed Git commit.')
    source_documents=register.get('source_documents',[])
    source_paths=[r.get('path') for r in source_documents if isinstance(r,dict)]
    require(len(source_paths)==len(set(source_paths))==19
            and all(nonempty(r.get('path')) and is_hash(r.get('sha256')) for r in source_documents),
            'DESIGN_SOURCE_INDEX_INVALID','Expected 16 source volumes and three governance documents, each with a unique path/digest.')
    gates = register.get('formal_gates', {})
    require(gates == {'G0':'REVIEW_PENDING','G1':'NOT_READY','G2':'NOT_RUN','G3':'NOT_RUN',
                      'G4-QEMU':'NOT_RUN','G5-ARCH':'NOT_RUN'},
            'FORMAL_GATE_PROMOTION_FORBIDDEN', 'Current formal gate state must remain explicit.')
    inherited = inventory.get('inherited_cases', [])
    r3 = inventory.get('r3_candidate_cases', [])
    new = candidates.get('cases', [])
    require(all(isinstance(r, dict) and nonempty(r.get('id')) for r in inherited+r3+new),
            'CATALOG_ROW_INVALID', 'Each source row needs its original ID.')
    if any(e['code'] == 'CATALOG_ROW_INVALID' for e in errors):
        return errors, set(), set()
    old_ids = [r['id'] for r in inherited]
    r3_ids = [r['id'] for r in r3]
    new_ids = [r['id'] for r in new]
    ids = old_ids + r3_ids + new_ids
    binding = register.get('catalog_binding', {})
    require(len(old_ids) == 171 and len(r3_ids) == 28 and len(new_ids) == 8,
            'CATALOG_COUNT_MISMATCH', 'Expected source groups are 171, 28 and 8.')
    require(len(ids) == len(set(ids)) == 207, 'CATALOG_ID_COLLISION',
            'All 207 original/candidate identities must remain unique.')
    require(set(new_ids) == {f'V303-ARCH-{i}' for i in range(101,109)},
            'NEW_CANDIDATE_SET_CHANGED', 'Only the eight existing V303 candidate IDs are expected.')
    require(inventory.get('inherited_ids') == old_ids and inventory.get('r3_candidate_ids') == r3_ids,
            'SOURCE_INDEX_MISMATCH', 'Index arrays must match the unmodified source rows.')
    require(binding.get('all_test_ids') == ids, 'REGISTER_ID_SET_MISMATCH',
            'The register must preserve source ordering and all 207 identities.')
    require((binding.get('inherited_count'), binding.get('new_candidate_count'), binding.get('total_count')) == (199,8,207),
            'REGISTER_COUNTS_INVALID', 'Registry counts cannot reduce the denominator.')
    require(binding.get('inherited_file_sha256') == input_hashes['inventory'],
            'INHERITED_BYTES_CHANGED', 'The original inherited source bytes, including missing/null metadata, must be retained.')
    require(binding.get('candidate_file_sha256') == input_hashes['candidates'],
            'CANDIDATE_BYTES_CHANGED', 'The eight original candidate records must be retained.')
    require(set(binding.get('formal_proof_classes', [])) == PROOF_CLASSES,
            'PROOF_CLASS_SET_CHANGED', 'No auxiliary host class may enter the formal proof-class namespace.')
    deleted = {'A12','A13','A14','E09','E10','E11','E12'} | {f'T{i:02}' for i in range(1,21)}
    require(not (set(ids) & deleted), 'DELETED_ID_REUSED', 'Deleted IDs must not be reused.')
    require(set(binding.get('deleted_ids_not_reusable', [])) == deleted,
            'DELETED_ID_RESERVATION_CHANGED', 'Historical deleted-ID reservations must remain intact.')
    legacy = {r['id'] for r in inherited if 'legacy_v4_test_id' in r}
    require(len(legacy) == 127 and set(binding.get('legacy_v4_ids', [])) == legacy,
            'LEGACY_V4_SCOPE_CHANGED', 'Verdict v4 covers only the 127 original IDs.')
    m14 = next((r for r in inherited if r['id'] == 'SEC-M14'), {})
    require('ARCH_A53' in m14.get('declared_proof_classes', []),
            'REQUIRED_ARCH_PROOF_REMOVED', 'SEC-M14 retains ARCH_A53.')
    for row in inherited + r3 + new:
        classes = row.get('declared_proof_classes', row.get('candidate_proof_classes', row.get('proof', [])))
        require(set(classes) <= PROOF_CLASSES, 'UNKNOWN_SOURCE_PROOF_CLASS', row['id'])
        for conditional in row.get('conditional_proof', []):
            require(conditional.get('proof_class') in PROOF_CLASSES,
                    'UNKNOWN_CONDITIONAL_PROOF_CLASS', row['id'])
    families = register.get('families', [])
    family_ids = [r.get('id') for r in families if isinstance(r,dict)]
    require(len(family_ids) == len(set(family_ids)) == 9 and set(family_ids) == EXPECTED_FAMILIES,
            'INTERFACE_FAMILY_SET_CHANGED', 'The nine ICD interface families must all be present.')
    for f in families:
        require(f.get('design_status') == 'Proposed' and f.get('g1_status') == 'NOT_READY',
                'FAMILY_PROMOTION_FORBIDDEN', str(f.get('id')))
        require(bool(f.get('owners')) and bool(f.get('source_sections')) and bool(f.get('freeze_exit')),
                'FAMILY_TRACEABILITY_MISSING', str(f.get('id')))
        require(set(f.get('related_test_ids', [])) <= set(ids), 'FAMILY_UNKNOWN_TEST_ID', str(f.get('id')))
        require(set(f.get('contract_dependencies', [])) <= EXPECTED_FAMILIES,
                'FAMILY_UNKNOWN_DEPENDENCY', str(f.get('id')))
        gaps = f.get('gaps', [])
        require(len(gaps) == 8 and {g.get('kind') for g in gaps} == REQUIRED_GAPS,
                'FREEZE_GAP_COVERAGE_MISSING', str(f.get('id')))
        require(all(g.get('status') == 'OPEN' and g.get('evidence') is None
                    and nonempty(g.get('required_artifact')) and nonempty(g.get('exit_condition')) for g in gaps),
                'FREEZE_GAP_FALSE_CLOSURE', str(f.get('id')))
        require(f.get('deployment_values') is None and f.get('deployment_values_status') == 'UNFROZEN',
                'DEPLOYMENT_VALUES_INVENTED', str(f.get('id')))
    requirements={f'REQ-303-{i:02}' for i in range(1,14)}
    mapped={item for f in families for item in f.get('requirements',[])}
    mapped.update(r.get('requirement') for r in register.get('scope_controls',[]))
    require(set(register.get('requirements',[]))==requirements and mapped==requirements,
            'REQUIREMENT_COVERAGE_CHANGED','All 13 ACM requirements need an interface or an explicit scope/traceability control.')
    return errors, set(ids), legacy


def validate_record(record, register, ids, legacy_ids, evidence_root):
    errors=[]
    def fail(code, detail):
        errors.append({'code':code,'detail':detail})
    if not isinstance(record,dict):
        return [{'code':'RECORD_TYPE_INVALID','detail':'Record must be an object.'}]
    for key in ['record_id','run_id','reason']:
        if not nonempty(record.get(key)):
            fail('RECORD_REQUIRED_FIELD', key)
    test_ids=record.get('test_ids')
    if not isinstance(test_ids,list) or not test_ids or not all(nonempty(x) for x in test_ids):
        fail('TEST_IDS_REQUIRED','At least one stable source test ID is required.')
        test_ids=[]
    if len(test_ids)!=len(set(test_ids)):
        fail('DUPLICATE_TEST_ID','A record may not repeat an ID.')
    if set(test_ids)-ids:
        fail('UNKNOWN_TEST_ID',str(sorted(set(test_ids)-ids)))
    kind=record.get('evidence_kind')
    if kind not in {'PLANNED_CHECK','HOST_ABSTRACT_MODEL','DOCUMENT_CHECK'}:
        fail('EVIDENCE_KIND_INVALID','This preparation validator does not ingest native/formal verdicts.')
    if record.get('formal_verdict')!='NOT_RUN':
        fail('FORMAL_VERDICT_FORBIDDEN','Auxiliary records cannot overwrite any formal proof result.')
    proof=record.get('proof_class')
    if proof is not None and proof not in PROOF_CLASSES:
        fail('UNKNOWN_PROOF_CLASS',str(proof))
    if proof is not None:
        fail('AUXILIARY_PROOF_CLASS_FORBIDDEN','Use proof_class=null; these records are not formal evidence.')
    if record.get('contract_frozen') is not False:
        fail('FREEZE_CLAIM_FORBIDDEN','The preparation record cannot certify a frozen contract.')
    source=record.get('source_commit')
    if not isinstance(source,str) or not GIT_SHA.fullmatch(source) or source!=register.get('source_commit'):
        fail('SOURCE_COMMIT_MISMATCH','Bind the exact reviewed base commit; omission or branch names are invalid.')
    result=record.get('result')
    if result not in {'PASS','FAIL','NOT_RUN'}:
        fail('RESULT_INVALID','Only scoped auxiliary PASS/FAIL/NOT_RUN is accepted.')
    if record.get('wire_format') == 'VERDICT_V4_320B' and not set(test_ids)<=legacy_ids:
        fail('LEGACY_V4_ID_FORBIDDEN','New textual IDs cannot be packed into the legacy 320-byte record.')
    if 'wire_format' in record:
        fail('WIRE_OUTPUT_FORBIDDEN','Preparation records do not serialize a machine Verdict.')
    if kind=='PLANNED_CHECK' and result!='NOT_RUN':
        fail('PLANNED_RESULT_INVALID','A planned check cannot report an execution result.')
    if result not in {'PASS','FAIL'}:
        return errors
    if not nonempty(record.get('claim_scope')):
        fail('CLAIM_SCOPE_REQUIRED','State the abstraction and exclusions.')
    if not is_hash(record.get('checker_sha256')):
        fail('CHECKER_HASH_REQUIRED','Executed checks must bind an actual checker file.')
    checker=safe_path(evidence_root,record.get('checker_path'))
    if checker is None:
        fail('CHECKER_PATH_INVALID','Checker path must remain inside the evidence root.')
    elif not checker.is_file():
        fail('CHECKER_FILE_MISSING',str(record.get('checker_path')))
    elif is_hash(record.get('checker_sha256')) and digest_file(checker)!=record['checker_sha256']:
        fail('CHECKER_HASH_MISMATCH','Checker bytes differ from the record.')
    profile=record.get('profile')
    if not isinstance(profile,dict) or not nonempty(profile.get('id')) or not is_hash(profile.get('sha256')):
        fail('PROFILE_REQUIRED','Executed checks need an explicit input-set/model-bound profile.')
    else:
        if profile.get('kind') not in {'ABSTRACT_MODEL_BOUND','DOCUMENT_INPUT_SET'}:
            fail('PROFILE_KIND_INVALID','A reduced host model cannot claim a deployed hardware profile.')
        if profile.get('kind')=='ABSTRACT_MODEL_BOUND':
            bounds=profile.get('bounds')
            if not isinstance(bounds,dict) or not bounds or not all(
                nonempty(key) and value is not None and value != '' and value != [] and value != {}
                for key,value in bounds.items()
            ):
                fail('MODEL_BOUNDS_REQUIRED','Model bounds must be a nonempty object with explicit nonempty declarations.')
        payload={k:v for k,v in profile.items() if k!='sha256'}
        if canonical_digest(payload)!=profile['sha256']:
            fail('PROFILE_HASH_MISMATCH','Hash is SHA-256 of canonical profile JSON excluding sha256.')
    design=record.get('design_ref')
    allowed={r['path']:r['sha256'] for r in register.get('source_documents',[])}
    if (not isinstance(design,dict) or not nonempty(design.get('path'))
            or design.get('path') not in allowed or not is_hash(design.get('sha256'))
            or allowed[design['path']]!=design['sha256']):
        fail('DESIGN_REF_MISMATCH','The scoped check must name a reviewed source design and its exact digest.')
    if not is_hash(record.get('input_sha256')):
        fail('INPUT_HASH_REQUIRED','Bind the concrete model input/profile or document input manifest.')
    input_file=safe_path(evidence_root,record.get('input_path'))
    if input_file is None:
        fail('INPUT_PATH_INVALID','Input path must remain inside the evidence root.')
    elif not input_file.is_file():
        fail('INPUT_FILE_MISSING',str(record.get('input_path')))
    elif is_hash(record.get('input_sha256')) and digest_file(input_file)!=record['input_sha256']:
        fail('INPUT_HASH_MISMATCH','Input bytes differ from the observed-result record.')
    artifacts=record.get('artifacts')
    if not isinstance(artifacts,list) or not artifacts:
        fail('ARTIFACTS_REQUIRED','An observed result must retain raw evidence artifacts.')
        return errors
    artifact_paths=[]
    for item in artifacts:
        if not isinstance(item,dict):
            fail('ARTIFACT_DESCRIPTOR_INVALID','Each artifact needs path and sha256.')
            continue
        path=safe_path(evidence_root,item.get('path'))
        if path is None:
            fail('ARTIFACT_PATH_INVALID',str(item.get('path')))
            continue
        artifact_paths.append(path)
        if not path.is_file():
            fail('ARTIFACT_FILE_MISSING',str(item.get('path')))
        elif not is_hash(item.get('sha256')) or digest_file(path)!=item['sha256']:
            fail('ARTIFACT_HASH_MISMATCH',str(item.get('path')))
    if len(artifact_paths)!=len(set(artifact_paths)):
        fail('ARTIFACT_PATH_DUPLICATE','Duplicate raw evidence paths are not extra independent evidence.')
    return errors


def validate_records(payload, register, ids, legacy_ids, evidence_root):
    errors=[]
    if not isinstance(payload,dict) or payload.get('artifact_kind')!='preparation_evidence_records_not_verdict':
        return [{'code':'RECORD_FILE_KIND_INVALID','detail':'Unexpected record container.'}],[]
    records=payload.get('records')
    if not isinstance(records,list):
        return [{'code':'RECORDS_ARRAY_REQUIRED','detail':'records must be an array.'}],[]
    seen=set()
    outcomes=[]
    for i,r in enumerate(records):
        row_errors=validate_record(r,register,ids,legacy_ids,evidence_root)
        record_id=r.get('record_id') if isinstance(r,dict) else None
        if isinstance(record_id,str) and record_id in seen:
            row_errors.append({'code':'RECORD_ID_COLLISION','detail':record_id})
        if isinstance(record_id,str):seen.add(record_id)
        errors.extend(dict(e,record_index=i,record_id=record_id) for e in row_errors)
        outcomes.append({'record_id':record_id,'metadata_valid':not row_errors,
                         'observed_result':r.get('result') if isinstance(r,dict) else None,
                         'formal_verdict':'NOT_RUN','error_codes':[e['code'] for e in row_errors]})
    return errors,outcomes


def selftest(fixtures,register,ids,legacy_ids):
    outcomes=[]
    with tempfile.TemporaryDirectory(prefix='cyx-v303-validator-fixtures-') as temporary:
        root=Path(temporary)
        (root/'checker.py').write_text('# synthetic fixture; not an OS checker\n')
        (root/'trace.json').write_text('{"fixture_only":true}\n')
        profile={'id':'synthetic-metadata-fixture','kind':'ABSTRACT_MODEL_BOUND','bounds':{'one_fixture':1}}
        profile['sha256']=canonical_digest(profile)
        planned={'record_id':'fixture-record','run_id':'synthetic','test_ids':['V303-ARCH-102'],
                 'evidence_kind':'PLANNED_CHECK','result':'NOT_RUN','formal_verdict':'NOT_RUN',
                 'proof_class':None,'contract_frozen':False,'source_commit':register['source_commit'],
                 'reason':'Synthetic validator fixture, not system evidence.'}
        auxiliary=dict(planned,evidence_kind='HOST_ABSTRACT_MODEL',result='PASS',
                       claim_scope='Synthetic metadata admissibility test only.',
                       checker_path='checker.py',checker_sha256=digest_file(root/'checker.py'),
                       profile=profile,design_ref=register['source_documents'][0],
                       input_path='trace.json',input_sha256=digest_file(root/'trace.json'),
                       artifacts=[{'path':'trace.json','sha256':digest_file(root/'trace.json')}])
        for fixture in fixtures['cases']:
            r=copy.deepcopy(planned if fixture['base']=='planned' else auxiliary)
            r.update(fixture.get('set',{}))
            for k in fixture.get('delete',[]):r.pop(k,None)
            if fixture.get('artifact_mutation')=='bad_digest':r['artifacts'][0]['sha256']='1'*64
            if fixture.get('artifact_mutation')=='escape':r['artifacts'][0]['path']='../outside.json'
            if fixture.get('artifact_mutation')=='missing':r['artifacts'][0]['path']='missing.json'
            if fixture.get('design_mutation')=='bad_digest':r['design_ref']['sha256']='2'*64
            if fixture.get('design_mutation')=='empty':r['design_ref']={}
            if fixture.get('design_mutation')=='unknown_null':r['design_ref']={'path':'unknown.md','sha256':None}
            if fixture.get('profile_mutation')=='empty_bounds':
                r['profile']['bounds']={}
                r['profile']['sha256']=canonical_digest({k:v for k,v in r['profile'].items() if k!='sha256'})
            if fixture.get('profile_mutation')=='missing_bounds':
                del r['profile']['bounds']
                r['profile']['sha256']=canonical_digest({k:v for k,v in r['profile'].items() if k!='sha256'})
            errors=validate_record(r,register,ids,legacy_ids,root)
            codes={e['code'] for e in errors}
            ok=(not errors) if fixture.get('expect_valid') else set(fixture.get('expect_codes',[]))<=codes and bool(errors)
            outcomes.append({'name':fixture['name'],'expected_behavior_observed':ok,
                             'expected_valid':fixture.get('expect_valid',False),
                             'observed_error_codes':sorted(codes)})
    return {'kind':'synthetic_validator_selftest_not_system_verification',
            'cases':outcomes,'case_count':len(outcomes),
            'all_expected_behaviors_observed':all(r['expected_behavior_observed'] for r in outcomes)}


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--register',type=Path,default=HERE/'freeze_register.json')
    parser.add_argument('--inventory',type=Path,default=HERE/'inherited_199.json')
    parser.add_argument('--candidates',type=Path,default=HERE/'candidates_8.json')
    parser.add_argument('--records',type=Path,default=HERE/'records.json')
    parser.add_argument('--evidence-root',type=Path,default=None)
    parser.add_argument('--self-test',type=Path,default=None)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args(argv)
    try:
        reg,inv,cand=load(args.register),load(args.inventory),load(args.candidates)
        hashes={'register':digest_file(args.register),'inventory':digest_file(args.inventory),
                'candidates':digest_file(args.candidates),'records':digest_file(args.records),
                'validator':digest_file(Path(__file__))}
        errors,ids,legacy=validate_catalog(reg,inv,cand,hashes)
        record_errors,records=validate_records(load(args.records),reg,ids,legacy,
                                               (args.evidence_root or args.records.parent).resolve())
        errors.extend(record_errors)
        blocked=[{'family':f['id'],'gap':g['kind'],'reason':g['required_artifact']}
                 for f in reg['families'] for g in f['gaps'] if g['status']=='OPEN']
        report={'artifact_kind':'preparation_validation_result_not_runtime_verdict',
                'format_version':1,'input_hashes':hashes,'structure_valid':not errors,
                'identity_count':len(ids),'legacy_v4_identity_count':len(legacy),
                'interface_family_count':len(reg['families']),'open_freeze_gap_count':len(blocked),
                'gate':'NOT_READY','formal_gate_promotion':False,'formal_test_results_modified':False,
                'errors':errors,'blocked':blocked,'records':records,
                'limits':['Checks declared metadata, traceability and local file hashes only.',
                          'Does not independently prove a trace truthful, re-run a model, approve a contract or validate native code.',
                          'Host-model PASS is scoped auxiliary information; formal proof_class and runtime verdict remain untouched.']}
        exit_code=0 if not errors else 2
        if args.self_test:
            report['validator_selftest']=selftest(load(args.self_test),reg,ids,legacy)
            if not report['validator_selftest']['all_expected_behaviors_observed']:exit_code=3
    except (OSError,ValueError,KeyError,TypeError) as exc:
        report={'artifact_kind':'preparation_validation_result_not_runtime_verdict',
                'structure_valid':False,'gate':'NOT_READY','formal_gate_promotion':False,
                'errors':[{'code':'INPUT_READ_OR_SHAPE_ERROR','detail':str(exc)}]}
        exit_code=2
    args.output.parent.mkdir(parents=True,exist_ok=True)
    args.output.write_text(json.dumps(report,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
    print(json.dumps({'structure_valid':report['structure_valid'],'gate':report['gate'],
                      'identity_count':report.get('identity_count'),'open_freeze_gap_count':report.get('open_freeze_gap_count'),
                      'selftest_cases':report.get('validator_selftest',{}).get('case_count'),
                      'selftests_ok':report.get('validator_selftest',{}).get('all_expected_behaviors_observed'),
                      'exit_code':exit_code},ensure_ascii=False))
    return exit_code


if __name__=='__main__':
    sys.exit(main())
