#!/usr/bin/env python3
"""Offline R7.12 design consumer and static regression. No kernel, formal proof, product verdict or runtime execution."""
import csv,json,hashlib,collections,copy,re,pathlib,sys,subprocess
P=pathlib.Path(__file__).resolve().parent
def read(f):return json.loads((P/f).read_text())
def table(f,root=P):
 with (root/f).open(encoding='utf-8-sig',newline='') as h:return list(csv.DictReader(h))
def sha(f):return hashlib.sha256((P/f).read_bytes()).hexdigest()
def by(rows,key):
 d={r[key]:r for r in rows};assert len(d)==len(rows),(key,len(rows));return d
def ptr(obj,p):
 for token in p.split('/')[1:]:
  token=token.replace('~1','/').replace('~0','~')
  obj=obj[int(token)] if isinstance(obj,list) else obj[token]
 return obj
def eval3(p,f):
 if 'fact' in p:return f.get(p['fact'])
 if 'not' in p:
  x=eval3(p['not'],f);return None if x is None else not x
 assert len(p)==1 and next(iter(p)) in ('all','any'),p
 vals=[eval3(q,f) for q in next(iter(p.values()))]
 if 'all' in p:return False if False in vals else None if None in vals else True
 return True if True in vals else None if None in vals else False

def select_rt(b,gate,scope,requested_model,case_intent,consumes_scope,exclusion_source=None,configuration_identity=None,direct_input_ready=None,judge_identity=None,composition_identity=None,observations=None):
 """Selection is about intended experiment/consumer, NOT actual entitlement or future results.
 Return only offline dispositions, never PASS/READY for production."""
 if gate not in [x['gate'] for x in b['consumer_gates']] or scope!=b['scope_profile_id']:return 'OUTSIDE_ORIGINAL_GATE_OR_SCOPE'
 allowed=b['configuration_result_scope']
 if requested_model is None:return 'UNBOUND_NOT_RUN'
 if allowed=='SERIAL_V1' and requested_model!='SERIAL_V1':return 'OUTSIDE_ORIGINAL_MODEL'
 if allowed=='PARALLEL_DAG_V1 with independent matching configuration identity' and requested_model!='PARALLEL_DAG_V1':return 'OUTSIDE_ORIGINAL_MODEL'
 if allowed=='explicit PARALLEL_DAG_V1 or named cross-model composition':
  if requested_model not in ('PARALLEL_DAG_V1','NAMED_COMPOSITION'):return 'OUTSIDE_ORIGINAL_MODEL'
  if requested_model=='NAMED_COMPOSITION' and not composition_identity:return 'UNBOUND_NOT_RUN'
 if case_intent is None or consumes_scope is None:return 'UNBOUND_NOT_RUN'
 if case_intent is False or consumes_scope is False:
  return 'EXCLUDED_WITH_SOURCE' if exclusion_source and all(exclusion_source.get(x) for x in ('owner','scope','reason','source_identity')) else 'UNBOUND_NOT_RUN'
 if not configuration_identity or direct_input_ready is not True or not judge_identity:return 'SELECTED_UNBOUND_NOT_RUN'
 # For a negative fixture the finite input includes intentionally absent/invalid target fields.
 # Current exit result is not an entry requirement.
 return 'SELECTED_INPUTS_BOUND_RESULT_NOT_RUN'

plan=read('verification/rt/CyxiaOS_RT_Evidence_Plan_R1_2.json')
mat=by(table('verification/rt/CyxiaOS_RT_Verification_Matrix_R1_2.csv'),'test_id')
obs=by(plan['obligations'],'obligation_id')
schema=read('r712_schema.json')
r711=read('r711_schema.json')
wp=by(table('implementation_map.csv'),'work_package')
S=by([s for w in wp.values() for s in json.loads(w['r710_effective_slices'])],'key')
V=by(table('verification_matrix.csv'),'candidate_test_id')
C=by(table('cross_module_cases.csv'),'case_id')
R=by(table('requirements_traceability.csv'),'requirement')
I=by(table('interface_catalog.csv'),'interface_id')
G=by(table('profile_parameters.csv'),'parameter_group')
B=by(table('benchmark_profiles.csv'),'id')
A=by(table('audit_closure_matrix.csv'),'finding_id')
assert (len(wp),len(S),len(V),len(C),len(R),len(I),len(G),len(B),len(A))==(60,115,527,502,93,89,60,17,117)
assert len(mat)==66 and len(obs)==278
for f in r711['source_files']:
 p=P/f['path']; b=p.read_bytes();assert len(b)==f['bytes'] and sha(f['path'])==f['sha256'] and hashlib.sha1(f'blob {len(b)}\0'.encode()+b).hexdigest()==f['git_blob']
assert collections.Counter(o['evidence_kind'] for o in obs.values())==plan['planned_counts_by_kind']
assert sum(map(len,plan['case_index'].values()))==278
assert all(x['result']['status']=='NOT_RUN' and x['result']['result_identity'] is None for x in obs.values())

def validate(d, check_reverse=True, check_image=True):
 assert d['revision']=='R7.12' and d['runtime']=='NOT_RUN' and d['formal_verdict'] is False and d['actual_registry'] is None and d['actual_judge'] is None and not d['new_formal_ids']
 cases=d['case_bridges']; assert set(cases)==set(mat)
 ob=by(d['obligation_bridges'],'obligation_id');assert set(ob)==set(obs)
 for cid,c in cases.items():
  assert c['case_id']==cid and c['scope']==mat[cid]['configuration_result_scope'] and c['case_specific_criterion']==mat[cid]['pass_criterion']
  assert c['entitlement_is_observation_not_selector'] is True
  assert c['original_rt_wp'] in {f'WP-{i:02}' for i in range(1,11)}
  assert {a['owner'] for a in c['links']}==set(mat[cid]['owner'].split('/'))
  for a in c['links']:
   k=a['slice'];assert k in S and S[k]['owner']==a['owner'] and S[k]['wp']==a['work_package'] and S[k]['stage']==a['engineering_stage']
   assert a['ordinary_slice_scope_not_rt_selector'] and a['binding']=='UNBOUND' and a['role']=='RT_SEMANTIC_BINDING_ANCHOR'
 for oid,b in ob.items():
  o=obs[oid]
  for k in ['case_id','scope_profile_id','configuration_result_scope','producer_stage']:assert b[k]==o[k],(oid,k)
  assert b['source_owner']==o['owner'] and b['rt_work_package']==cases[o['case_id']]['original_rt_wp']
  assert set(b['producer_binding_anchors'])=={a['slice'] for a in cases[o['case_id']]['links'] if a['owner'] in o['owner'].split('/')}
  assert {k[:3] for k in b['producer_binding_anchors']}==set(o['owner'].split('/'))
  assert [x['gate'] for x in b['consumer_gates']]==o['consumer_gates']
  for x in b['consumer_gates']:
   assert x['stage']==plan['consumer_gates'][x['gate']]['stage'] and x['purpose']==plan['consumer_gates'][x['gate']]['purpose']
   assert x['role']==('SAME_STAGE_EXIT' if x['stage']==o['producer_stage'] else 'MATCHED_PRIOR_EVIDENCE_AT_CONSUMER')
   assert x['actual_evidence'] is None
  assert b['entry']['not_future_result'] and b['entry']['actual_profile'] is None and b['entry']['actual_judge'] is None and b['exit']['actual_result'] is None and b['exit']['runtime']=='NOT_RUN'
 ptrs=by([dict(x,key=x['model']+':'+x['pointer']) for x in d['profile_pointer_bridges']],'key')
 expected={}
 for name,model in [('CyxiaOS_RT_Profile_Candidate_R1_2.json','SERIAL_V1'),('CyxiaOS_RT_Parallel_Profile_Candidate_R1_2.json','PARALLEL_DAG_V1')]:
  fn='verification/rt/'+name;p=read(fn);assert p['activation_state']=='NOT_ACTIVE' and p['runtime_validation']=='NOT_RUN'
  for r in p['unbound_fields']:expected[model+':'+r['json_pointer']]=(fn,p,r)
 assert set(ptrs)==set(expected) and len(ptrs)==195
 for k,x in ptrs.items():
  fn,p,r=expected[k];assert x['source']==fn and x['source_record']==r and x['consumer_gate_original']==r['consumer_gate'] and ptr(p,x['pointer']) is None
  assert x['group'] in G and x['units_candidate'] and x['anchor_slices'] and set(x['anchor_slices'])<=S.keys()
  assert all(S[z]['wp'] in G[x['group']]['work_package'].split(';') for z in x['anchor_slices'])
  assert x['status']=='UNBOUND' and x['not_future_result'] and all(x[k] is None for k in ['source_value','actual_binding','actual_units','clock_domain','generation'])
  assert x['conditional_scope']==p['unbound_field_applicability'].get('conditional_fields',{}).get(x['pointer'])
 assert len(d['semantic_interface_associations'])==13
 for x in d['semantic_interface_associations'].values():assert x['candidate_interface_ids'] and set(x['candidate_interface_ids'])<=I.keys() and x['status']=='UNBOUND' and x['actual_operations'] is None
 assert set(d['mixed_benchmarks'])=={'B02','B06','EB03','EB04','EB09'}
 variants=[]
 for bid,arr in d['mixed_benchmarks'].items():
  base={m['metric_id'] for m in json.loads(B[bid]['r710_metric_contract'])['metrics']}
  for x in arr:
   variants.append(x['case_id']);assert x['case_id'] in C and x['case_id'].startswith('R711-RT-MIX-')
   assert x['original_metric_ids'] and set(x['original_metric_ids'])<=base
   assert x['scope'] and x['stage'] and x['runtime']=='NOT_RUN' and x['paired_identity'] is None and x['threshold'] is None
   probes=by(x['probe_contracts'],'probe_id');assert {'rt.release','rt.cpu','rt.deadline','rt.supply','rt.outcome'}<=probes.keys()
   assert all(p['owner'] and p['semantics'] and p['unit'] and p['state']=='UNBOUND' and all(p[k] is None for k in ['actual_probe','clock_domain','quality','threshold','minimum_samples']) for p in probes.values())
 assert len(variants)==8 and set(variants)=={f'R711-RT-MIX-{i:02}' for i in range(1,5)}
 if check_reverse:
  for k,r in wp.items():assert set(json.loads(r['r712_consumer'])['rt_case_refs'])=={c for c,x in cases.items() if any(l['work_package']==k for l in x['links'])}
  for k,r in I.items():assert set(json.loads(r['r712_consumer'])['rt_semantic_refs'])=={n for n,x in d['semantic_interface_associations'].items() if k in x['candidate_interface_ids']}
  for k,r in G.items():assert set(json.loads(r['r712_consumer'])['rt_pointer_refs'])=={i for i,x in ptrs.items() if k==x['group']}
  for k,r in B.items():assert set(json.loads(r['r712_consumer'])['rt_variants'])=={x['variant'] for x in d['mixed_benchmarks'].get(k,[])}
  for k,r in C.items():
   a=json.loads(r['r712_consumer']);assert set(a['benchmark_variants'])=={bid+':'+v['variant'] for bid,arr in d['mixed_benchmarks'].items() for v in arr if v['case_id']==k}
 if check_image:
  f=d['figure'];assert f['svg']=='architecture_R7.12.svg' and f['png']=='architecture_R7.12.png' and sha(f['svg'])==f['sha256'] and sha(f['png'])==f['png_sha256']
validate(schema)
# Read all current record roles with no duplicate proof selection.
counts=collections.Counter()
for k,r in V.items():
 a=json.loads(r['r712_consumer']);field=a['field'];g=json.loads(r[field]);counts[a['role']]+=1
 assert g['row_id']==k and g['status']=='NOT_RUN' and g['actual_registry'] is None and g['actual_judge'] is None
 if k in mat:
  assert field=='r711_proof_graph' and a['case_bridge']==k and g['original_matrix']==mat[k] and g['proofs']==[obs[q] for q in plan['case_index'][k]]
 else:assert field=='r710_proof_graph' and g['role']!='MISSING_ATOMIC_PLAN'
assert counts=={'RT_ORIGINAL_ATOMIC':66,'NON_RT_INHERITED':461}
cc=collections.Counter()
for k,r in C.items():
 a=json.loads(r['r712_consumer']);cc[a['role']]+=1
 if a['role']=='NON_RT_INHERITED':
  c=json.loads(r['r710_selection']);assert c['role']
 else:assert r['case_kind']=='R711_REVIEW_CANDIDATE' and r['status']=='NOT_RUN'
assert cc=={'NON_RT_INHERITED':498,'MIXED_DESIGN_CANDIDATE':4}
for k,r in R.items():
 a=json.loads(r['r712_consumer']);assert a['field']==('r711_rt_relation' if k.startswith('RT-R') else 'r710_relation')
 if k.startswith('RT-R'):assert set(a['rt_cases'])=={c for c,m in mat.items() if k in m['requirement_ids'].split(';')} and r['runtime']=='NOT_RUN'
# Full original non-RT slice graphs, metric and field contracts; validate every selected dependency as in R7.10.
base=read('r710_schema.json');names=set(base['feature_facts'])|{'CPU'}
for features,stage in [(set(),'M1'),({'NETWORK','NETWORK_STREAM'},'M3'),({'KV_CPU'},'M2'),({'DEVICE'},'M4'),({'COLD_ANON'},'M2'),({'GRAPH_CPU'},'M2'),({'GRAPH_CPU','GRAPH_CPU_STREAM'},'M2'),({'DURABLE_ROOT'},'M2'),({'DEVICE','GRAPH_DEVICE','GRAPH_DEVICE_STREAM'},'M4')]:
 f={n:n in {'CPU','PLATFORM_IO',*features} for n in names}
 chosen={k for k,s in S.items() if s['stage']<=stage and eval3(s['selection'],f) is True}
 for k in chosen:
  for e in S[k]['contracts']:
   if eval3(e['when'],f) is True:assert e['slice'] in chosen and eval3(e['target_selection'],f) is True
  assert S[k]['exit_status']=='NOT_RUN'
fields=by([m for r in G.values() for m in json.loads(r['r710_field_contract'])],'key');assert len(fields)==262 and all(m['value'] is None and set(m['direct_consumer_slices'])<=S.keys() for m in fields.values())
metrics=by([m for r in B.values() for m in json.loads(r['r710_metric_contract'])['metrics']],'metric_id');assert len(metrics)==110
for r in I.values():assert json.loads(r['r710_selection_contract'])
# Selection fixtures: all original obligations select independent of actual entitlement/result,
# test input completeness is not the same as target configuration validity.
fixture_count=0
for b in schema['obligation_bridges']:
 model='SERIAL_V1' if b['configuration_result_scope']=='SERIAL_V1' else 'PARALLEL_DAG_V1'
 for g in b['consumer_gates']:
  for observation in [None,{'authorized':False,'activated':False,'M':None}, {'authorized':True,'activated':False}, {'authorized':True,'activated':True}]:
   assert select_rt(b,g['gate'],b['scope_profile_id'],model,True,True,observations=observation)=='SELECTED_UNBOUND_NOT_RUN'
   fixture_count+=1
  assert select_rt(b,g['gate'],b['scope_profile_id'],model,True,True,configuration_identity='synthetic-fixture',direct_input_ready=True,judge_identity='offline-fixture')=='SELECTED_INPUTS_BOUND_RESULT_NOT_RUN'
  assert select_rt(b,g['gate'],b['scope_profile_id'],model,True,None)=='UNBOUND_NOT_RUN'
  assert select_rt(b,g['gate'],b['scope_profile_id'],model,False,True)=='UNBOUND_NOT_RUN'
  assert select_rt(b,g['gate'],b['scope_profile_id'],model,False,True,exclusion_source={'owner':'fixture','scope':'fixture','reason':'declared excluded','source_identity':'fixture'})=='EXCLUDED_WITH_SOURCE'
# explicit negative branches (target GENERAL subject is distinct from requested proof model)
neg=0
for case in ('RT-T01','RT-T02','RT-T03','RT-T51'):
 for b in schema['obligation_bridges']:
  if b['case_id']!=case:continue
  model='SERIAL_V1' if b['configuration_result_scope']=='SERIAL_V1' else 'PARALLEL_DAG_V1'
  for o in [{'missing_config':True},{'authorized':False},{'stale_generation':True},{'subject_mode':'GENERAL','width':2},{'subject_model':'SERIAL_V1','width':2},{'M':None}]:
   assert select_rt(b,b['consumer_gates'][0]['gate'],b['scope_profile_id'],model,True,True,observations=o)=='SELECTED_UNBOUND_NOT_RUN';neg+=1
# Mutations are purely offline corruptions of in-memory design JSON; verify rejection.
mutations=[]
tests=[('missing obligation',lambda d:d['obligation_bridges'].pop()),('wrong gate',lambda d:d['obligation_bridges'][0]['consumer_gates'][0].update(gate='FAKE')),('wrong scope',lambda d:d['obligation_bridges'][0].update(scope_profile_id='INVALID')),('null pointer wrong path',lambda d:d['profile_pointer_bridges'][0].update(pointer='/nonexistent')),('fabricated value',lambda d:d['profile_pointer_bridges'][0].update(source_value=0)),('wrong figure hash',lambda d:d['figure'].update(sha256='invalid')),('missing probe',lambda d:d['mixed_benchmarks']['B02'][0]['probe_contracts'].pop(0)),('missing owner anchor',lambda d:d['case_bridges']['RT-T01']['links'].pop())]
for name,mutate in tests:
 d=copy.deepcopy(schema);mutate(d)
 try:validate(d)
 except (AssertionError,KeyError,ValueError,IndexError):mutations.append(name)
 else:raise AssertionError('mutation passed: '+name)
assert len(mutations)==len(tests)
for f in [*P.glob('*.md'),*(P/'modules').glob('*.md')]:
 t=f.read_text();assert 'R7.12 唯一实施入口' in t,(f,'no current entry')
 anchors=collections.Counter(re.findall(r'<a id="([^"]+)"',t));assert all(v==1 for v in anchors.values()),f
 for link in re.findall(r'\]\(([^\n)]+)\)',t):
  if link.startswith(('#','http:','https:','mailto:')):continue
  target=link.split('#')[0]
  if target:assert (f.parent/target).exists(),(f,target)
assert len(list((P/'modules').glob('*.md')))==15
assert 'id="r712-integration"' in (P/'16_Integration.md').read_text()
assert '(architecture_R7.12.svg)' in (P/'README.md').read_text() and '(architecture_R7.12.svg)' in (P/'00_Contract.md').read_text()
assert len(schema['historical_source_locators'])==46 and all(x['source_commit'] is None for x in schema['historical_source_locators'])
historical='NOT_COMPARED'
if len(sys.argv)>1:
 old=pathlib.Path(sys.argv[1]).resolve()
 for fn in ['verification_matrix.csv','requirements_traceability.csv','implementation_map.csv','interface_catalog.csv','profile_parameters.csv','cross_module_cases.csv','audit_closure_matrix.csv','benchmark_profiles.csv']:
  prev=table(fn,old);now=table(fn);assert [{k:r[k] for k in prev[0]} for r in now[:len(prev)]]==prev,fn
 for fn in ['r710_schema.json','r711_schema.json','verify_r710.py','verify_r711.py','architecture_R7.10.svg','architecture_R7.11.svg']:
  assert (old/fn).read_bytes()==(P/fn).read_bytes(),fn
 historical='ALL_R711_CSV_ORIGINAL_FIELDS_AND_ROWS_PLUS_ORIGINAL_SCHEMAS_PRESERVED'
manifest=read('manifest.json')
assert manifest['design']=='V0.4-R7.12-LLD-DRAFT' and manifest['runtime_status']=='NOT_RUN' and manifest['formal_verdict'] is False
assert manifest['counts']['audit_findings']==117 and manifest['counts']['cross_module_cases']==502 and manifest['counts']['requirement_index_rows']==93
# manifest generated after initial verifier execution (self-check output excluded at first); when present check all registered files.
if manifest.get('files'):
 for r in manifest['files']:assert sha(r['path'])==r['sha256'] and (P/r['path']).stat().st_size==r['bytes'],r['path']
 assert {r['path'] for r in manifest['files']}=={str(p.relative_to(P)) for p in P.rglob('*') if p.is_file() and p.name!='manifest.json'}
print(json.dumps({'status':'PASS_STATIC_DESIGN_SELF_CHECK','runtime':'NOT_RUN','formal_verdict':False,'independent_review':'PENDING','counts':{'RT_cases':66,'original_obligations':278,'RT_profile_pointers':195,'verification_rows':527,'non_rt_verification':461,'cross_module_cases':502,'requirements':93,'work_packages':60,'slices':115,'interfaces':89,'parameters':60,'benchmarks':17,'audit_records':117,'mixed_variants':8},'fixture_runs':fixture_count,'specific_negative_fixtures':neg,'mutations_rejected':mutations,'historical':historical},ensure_ascii=False,indent=2))
