#!/usr/bin/env python3
"""R7.11 static design consistency; not kernel tests or proof of strict schedulability."""
import pathlib,sys,hashlib,json,csv,re,collections,math
P=pathlib.Path(__file__).resolve().parent
def read(f):return json.loads((P/f).read_text())
def table(f,root=P):
 with (root/f).open(encoding='utf-8-sig',newline='') as h:return list(csv.DictReader(h))
def sha(f):return hashlib.sha256(f.read_bytes()).hexdigest()
def git(f):
 b=f.read_bytes();return hashlib.sha1(f'blob {len(b)}\0'.encode()+b).hexdigest()
s=read('r711_schema.json')
for f in s['source_files']:
 p=P/f['path'];assert p.stat().st_size==f['bytes'] and sha(p)==f['sha256'] and git(p)==f['git_blob'],f
ep=read('verification/rt/CyxiaOS_RT_Evidence_Plan_R1_2.json')
mat=table('verification/rt/CyxiaOS_RT_Verification_Matrix_R1_2.csv')
bycase={r['test_id']:r for r in mat}
ob={r['obligation_id']:r for r in ep['obligations']}
assert len(mat)==len(bycase)==len(ep['case_index'])==66 and len(ob)==len(ep['obligations'])==278
assert collections.Counter(x['evidence_kind'] for x in ob.values())==ep['planned_counts_by_kind']
assert collections.Counter(x['producer_stage'] for x in ob.values())==ep['planned_counts_by_producer_stage']
assert set(ob)==set(q for v in ep['case_index'].values() for q in v)
assert sum(map(len,ep['case_index'].values()))==278
for x in ob.values():
 assert x['case_id'] in bycase and x['obligation_id'] in ep['case_index'][x['case_id']]
 assert set(x['consumer_gates']) <= set(ep['consumer_gates'])
 assert x['scope_profile_id'] in ep['scope_profiles']
 assert x['result']['status']=='NOT_RUN'
 assert all(x['result'][k] is None for k in ['evidence_reference','evidence_digest','result_identity','criterion_outcomes'])
 assert x['execution_model_scope'] in {'SERIAL_V1','PARALLEL_DAG_V1','COMMON_CONTRACT'}
wp=table('implementation_map.csv')
keys={z['key'] for r in wp for z in json.loads(r['r710_effective_slices'])}
assert len(wp)==60 and len(keys)==115
vr=table('verification_matrix.csv'); assert len(vr)==527
actual={}
for row in vr:
 c=row['candidate_test_id']
 if c not in bycase:assert row['r711_proof_graph']=='';continue
 g=json.loads(row['r711_proof_graph']);actual[c]=g
 assert g['role']=='INHERITED_RT_ATOMIC_PLAN_RESTORED' and g['row_id']==c
 assert g['original_matrix']==bycase[c]
 assert g['proofs']==[ob[q] for q in ep['case_index'][c]]
 assert g['selection']['execution_model_scope']==bycase[c]['execution_model_scope']
 assert g['selection']['configuration_result_scope']==bycase[c]['configuration_result_scope']
 assert set(g['selection']['reference_only_slices'])<=keys
 assert g['actual_registry'] is None and g['actual_judge'] is None and g['status']=='NOT_RUN'
 assert json.loads(row['r710_proof_graph'])['role']=='MISSING_ATOMIC_PLAN'
assert set(actual)==set(bycase)
req=table('requirements_traceability.csv'); assert len(req)==93
rtd={r['requirement']:r for r in req if r['requirement'].startswith('RT-R')}
assert set(rtd)=={f'RT-R{i:02}' for i in range(1,29)}
for rid,r in rtd.items():
 expected={c for c,m in bycase.items() if rid in re.findall(r'RT-R\d+',m['requirement_ids'])}
 assert expected and set(r['cases'].split(';'))==expected and r['runtime']=='NOT_RUN'
 assert set(json.loads(r['r711_rt_relation'])['reference_only_slices'])<=keys
assert len(table('interface_catalog.csv'))==89 and len(table('profile_parameters.csv'))==60 and len(table('benchmark_profiles.csv'))==17
cm=table('cross_module_cases.csv'); a=table('audit_closure_matrix.csv')
assert len(cm)==502 and len(a)==109
assert len([r for r in cm if r['case_kind']=='R711_REVIEW_CANDIDATE' and r['status']=='NOT_RUN'])==4
for f in (P/'modules').glob('*.md'):
 t=f.read_text()
 assert 'R7.11 唯一实施入口' in t and 'R7.11 当前实时执行约束' in t and 'R7.11 原生实时合同的继承条款' in t
 assert '[16 §18](../16_Integration.md#r711-integration)' in t
assert len(list((P/'modules').glob('*.md')))==15
assert 'id="r711-integration"' in (P/'16_Integration.md').read_text()
for f in P.rglob('*.md'):
 a=collections.Counter(re.findall(r'<a id="([^"]+)"',f.read_text()))
 assert not [k for k,v in a.items() if v>1],str(f)
historical='NOT_COMPARED'
if len(sys.argv)>1:
 old=pathlib.Path(sys.argv[1])
 for fn in ['verification_matrix.csv','requirements_traceability.csv','implementation_map.csv','interface_catalog.csv','profile_parameters.csv','cross_module_cases.csv','audit_closure_matrix.csv','benchmark_profiles.csv']:
  before=table(fn,old);after=table(fn)
  assert [{k:r[k] for k in before[0]} for r in after[:len(before)]]==before,fn
 historical='ALL_ORIGINAL_FIELDS_AND_ROWS_PRESERVED'
# independent toy integer arithmetic only: never qualifies actual RT obligations.
def rta(A,B,hp,D,J=0):
 w=A+B
 for _ in range(256):
  nxt=A+B+sum(math.ceil((w+j)/t)*a for a,t,j in hp)
  if nxt==w:return w if J+w<=D else None
  if J+nxt>D:return None
  w=nxt
 return None
assert rta(3,0,[(4,10,0)],8)==7
assert rta(3,0,[(4,10,0)],6) is None
assert 3+4>8-4 # original RT-T41 transition counterexample, necessary capacity failure
assert 4<=5 and 8<=2*5 # DAG necessary conditions only; not a sufficient proof
Q,S,U,F=10,3,4,3;assert S+U+F==Q and S+U+4>Q
evidence={'status':'PASS_STATIC_DESIGN_SELF_CHECK','runtime':'NOT_RUN','formal_verdict':'UNBOUND','independent_review':'PENDING','historical_preservation':historical,'original_files':len(s['source_files']),'original_requirements':len(rtd),'original_cases':len(actual),'original_obligations':len(ob),'obligations_by_kind':ep['planned_counts_by_kind'],'obligations_by_producer_stage':ep['planned_counts_by_producer_stage'],'source_sections':len(s['source_sections']),'modules':15,'interfaces':89,'work_packages':60,'slices':115,'mixed_candidates':4,'assertions':['exact source Git blob/SHA-256; original objects and per-case scopes preserved','distinct evidence categories and original consumer gates; no execution result','no new formal IDs; no additional ordinary task eligibility','source requirements linked to all original cases; reference-only slice anchors','model arithmetic fixtures only; not actual RT evidence']}
print(json.dumps(evidence,ensure_ascii=False,indent=2))
