"""Offline design consistency check; not OS code, formal proof, build or runtime validation.
Run with Python 3, optional path to exact R7.9 extracted directory for full historical compare.
Without that path historical_preservation is HISTORICAL_UNAVAILABLE (never a historical PASS);
--require-historical exits 2 instead of reporting a self-check pass without the comparison.
"""
import csv,json,collections,pathlib,sys,math,hashlib,argparse
P=pathlib.Path(__file__).parent
# The legacy checks use assert; an optimized interpreter would silently skip them.
if not __debug__:
    sys.exit('R710_INPUT_INTEGRITY: run without Python -O/PYTHONOPTIMIZE')

def verify_input_manifest():
    manifest=json.loads((P/'manifest.json').read_text(encoding='utf-8'))
    root=P.resolve()
    seen=set()
    entries=manifest.get('files', [])
    if len(entries)!=34:
        sys.exit('R710_INPUT_INTEGRITY: expected 34 inventory entries')
    for entry in entries:
        name=entry['path']
        target=(P/name).resolve()
        if name in seen or not target.is_relative_to(root) or name=='manifest.json':
            sys.exit('R710_INPUT_INTEGRITY: invalid or duplicate inventory path '+name)
        seen.add(name)
        if not target.is_file():
            sys.exit('R710_INPUT_INTEGRITY: missing '+name)
        data=target.read_bytes()
        if len(data)!=entry['bytes'] or hashlib.sha256(data).hexdigest()!=entry['sha256']:
            sys.exit('R710_INPUT_INTEGRITY: byte or SHA-256 mismatch '+name)
    # Validate the complete known design input set, not only whatever entries
    # a manifest happens to list; the checked-out Git tree authenticates manifest.json.
    expected={str(x.relative_to(P)) for x in P.glob('modules/*.md')}
    expected.update({
        '00_Contract.md','16_Integration.md','17_Common_Contracts.md','18_ICD.md',
        'README.md','architecture_R7.10.svg','audit_closure_matrix.csv',
        'benchmark_profiles.csv','cross_module_cases.csv','implementation_map.csv',
        'interface_cases.csv','interface_catalog.csv','interface_reuse.csv',
        'profile_parameters.csv','r710_schema.json','r710_static_evidence.json',
        'requirements_traceability.csv','verification_matrix.csv','verify_r710.py',
    })
    if seen!=expected:
        sys.exit('R710_INPUT_INTEGRITY: inventory differs from recognized design inputs')

verify_input_manifest()
def rows(n,base=P):
    return list(csv.DictReader((base/(n+'.csv')).open(encoding='utf-8-sig')))
def eval3(p,f):
    if 'fact' in p:return f.get(p['fact'])
    if 'not' in p:
        x=eval3(p['not'],f);return None if x is None else not x
    vals=[eval3(q,f) for q in next(iter(p.values()))]
    if 'all' in p:return False if False in vals else None if None in vals else True
    if 'any' in p:return True if True in vals else None if None in vals else False
    raise ValueError(p)
def disposition(c,f):
    v=eval3(c['case_intent'],f)
    if v is False:return 'N/A_REQUIRES_SOURCE'
    if v is None:return 'NOT_RUN'
    r=eval3(c['profile_requirements'],f) if c.get('profile_requirements') else True
    return 'SELECTED_UNBOUND' if r is True else 'CONFIG_CONFLICT' if r is False else 'NOT_RUN'
S={s['key']:s for w in rows('implementation_map') for s in json.loads(w['r710_effective_slices'])}
C={r['case_id']:json.loads(r['r710_selection']) for r in rows('cross_module_cases')}
V={r['candidate_test_id']:json.loads(r['r710_proof_graph']) for r in rows('verification_matrix')}
B=[m for r in rows('benchmark_profiles') for m in json.loads(r['r710_metric_contract'])['metrics']]
fields=[m for r in rows('profile_parameters') for m in json.loads(r['r710_field_contract'])]
schema=json.loads((P/'r710_schema.json').read_text())
assert len(S)==115 and len(C)==498 and len(V)==527 and len(B)==110 and len(fields)==262
assert len(rows('implementation_map'))==60 and len(rows('interface_catalog'))==89 and len(rows('profile_parameters'))==60 and len(rows('benchmark_profiles'))==17 and len(rows('requirements_traceability'))==65 and len(rows('audit_closure_matrix'))==103
# The human-readable summary must agree with the machine indexes. Keep the
# exact R7.10 revision tokens and reject the superseded R7.8-only table totals.
readme=(P/'README.md').read_text()
for token in ('498跨模块记录','103审核记录','65需求索引'):
    assert token in readme, token
assert '485（' not in readme and '索引37行' not in readme and '审核追溯 | 90' not in readme
assert len(set(x['key'] for x in fields))==len(fields) and all(x['value'] is None and x['direct_consumer_slices'] and set(x['direct_consumer_slices'])<=S.keys() and x['type']!='OWNER_DECLARED_TYPED_VALUE' for x in fields)
assert len(set(x['metric_id'] for x in B))==len(B)
assert all(x['actual_registry'] is None and x['actual_judge'] is None and x['status']=='NOT_RUN' for x in V.values())
assert len([x for x in V.values() if x['role']=='INHERITED_STABLE'])==127
assert len([x for x in V.values() if x['role']=='MISSING_ATOMIC_PLAN'])==66
prior=collections.Counter();exitc=collections.Counter()
for x in V.values():
    for e in x['other_consumers']:
        if e.get('role')=='PRIOR_EVIDENCE' and e.get('gate') in ('B2','B3','B4'):
            prior[e['gate']]+=1; assert e['checkpoint']=={'B2':'BP-C07','B3':'BP-C10','B4':'BP-C13'}[e['gate']] and e['timing']=='admission'
        if e.get('role')=='EXIT' and e.get('gate') in ('B1','B2','B3','B4'):
            exitc[e['gate']]+=1;assert e['checkpoint']=={'B1':'BP-C06','B2':'BP-C09','B3':'BP-C12','B4':'BP-C14'}[e['gate']]
assert prior=={'B2':21,'B3':46,'B4':91} and exitc=={'B1':21,'B2':34,'B3':36,'B4':33}
assert len(schema['browser_checkpoints'])==15
assert 'selected_build_enables_wasm' in json.dumps(V['BP-T17-06'])
rft=V['RF-T16']['other_consumers'][0]['selection']
assert eval3(rft,{'original_scope:RF-T16':True,'planned_affected_owner_switch':True,'actual_affected_owner_switch':False}) is True
assert eval3(rft,{'original_scope:RF-T16':True,'planned_affected_owner_rollback_enable':True}) is True
names=set(schema['feature_facts'])|{'CPU'}
# PLATFORM_IO is explicit. In particular a missing-device negative case
# must not turn an otherwise CPU-only baseline into an I/O deployment.
configs=[
    ('CPU-only','M1',[]),
    ('network-stream','M3',['PLATFORM_IO','NETWORK','NETWORK_STREAM']),
    ('KV-CPU','M2',['PLATFORM_IO','KV_CPU']),
    ('device','M4',['PLATFORM_IO','DEVICE']),
    ('cold','M2',['PLATFORM_IO','COLD_ANON']),
    ('buffered-graph','M2',['PLATFORM_IO','GRAPH_CPU']),
    ('stream-graph','M2',['PLATFORM_IO','GRAPH_CPU','GRAPH_CPU_STREAM']),
    ('durable-root','M2',['PLATFORM_IO','DURABLE_ROOT']),
    ('device-stream','M4',['PLATFORM_IO','DEVICE','GRAPH_DEVICE','GRAPH_DEVICE_STREAM']),
]
# Expand the original nine examples with a finite independent matrix:
# CPU-only (with PLATFORM_IO explicitly false), every single feature, and
# every pair with its transitive parents, across all five implementation stages.
# Unknown consumption is retained as pending, never treated as an absent edge.
def closed_profile(yes):
    f={name:False for name in names}
    f['CPU']=True
    visiting=set()
    def select(name):
        if name in visiting:
            raise ValueError('feature parent cycle '+name)
        if f[name]:
            return
        visiting.add(name)
        for parent in schema['feature_facts'][name]['parents']:
            select(parent)
        visiting.remove(name)
        f[name]=True
    for name in yes:
        select(name)
    return f

def feature_profile_state(f):
    unknown=False
    for name,definition in schema['feature_facts'].items():
        if f.get(name) is not True:
            continue
        for parent in definition['parents']:
            if f.get(parent) is False:
                return 'CONFIG_CONFLICT'
            if f.get(parent) is None:
                unknown=True
    return 'UNBOUND' if unknown else 'DECLARED'

feature_names=sorted(schema['feature_facts'])
matrix_count=0
matrix_specs=[()] + [(x,) for x in feature_names]
matrix_specs.extend((x,y) for i,x in enumerate(feature_names) for y in feature_names[i+1:])
for selected in matrix_specs:
    f=closed_profile(selected)
    if feature_profile_state(f)!='DECLARED':
        raise ValueError('invalid declared feature closure '+str(selected))
    for stage in ('M1','M2','M3','M4','M5'):
        matrix_count+=1
        chosen={k for k,s in S.items() if s['stage']<=stage and eval3(s['selection'],f) is True}
        for k in chosen:
            for e in S[k]['contracts']:
                if eval3(e['when'],f) is True and (
                    e['slice'] not in chosen or eval3(e['target_selection'],f) is not True
                ):
                    raise ValueError(f'missing required dependency: {selected} {stage} {k} -> {e["slice"]}')
# Invalid and unknown parent declarations remain distinguishable.
for name,definition in schema['feature_facts'].items():
    for parent in definition['parents']:
        f=closed_profile([name])
        f[parent]=False
        if feature_profile_state(f)!='CONFIG_CONFLICT':
            raise ValueError('false parent failed closed: '+name)
        f[parent]=None
        if feature_profile_state(f)!='UNBOUND':
            raise ValueError('unknown parent was not blocked: '+name)

report={}
for n,stage,yes in configs:
    assert set(yes)<=names
    f={name:name in {'CPU',*yes} for name in names}
    for k,feature in schema['feature_facts'].items():
        if f[k]:assert all(f[a] for a in feature['parents'])
    chosen={k for k,s in S.items() if s['stage']<=stage and eval3(s['selection'],f) is True}
    pending=[];req=[]
    for k in chosen:
        for e in S[k]['contracts']:
            val=eval3(e['when'],f)
            if val is True:
                assert e['slice'] in chosen,(n,k,e['slice'])
                assert eval3(e['target_selection'],f) is True
                req.append([k,e['slice']])
            elif val is None:pending.append([k,e['slice']])
        assert S[k]['exit_status']=='NOT_RUN'
    # enumerate explicitly intended atomic cases for this feature scope; no actual outcome inferred
    candidates={k for k,c in C.items() if c['role'] in ('ATOMIC_SELECTED_ONLY','NEGATIVE_CONTRACT_ANCHOR') and c.get('primary_exact_slice') and (c.get('anchor_does_not_enable_feature') and S[c['primary_exact_slice']]['stage']<=stage or c['primary_exact_slice'] in chosen) and disposition(c,{**f,'case_scope:'+k:True})=='SELECTED_UNBOUND' and all(z in chosen for z in c.get('required_co_slices',[]))}
    report[n]={'stage':stage,'selected_slices':sorted(chosen),'required_edges':sorted(req),'unbound_conditional_edges':sorted(pending),'scope_compatible_atomic_candidates':sorted(candidates),'exit':'NOT_RUN'}
def check_case(k,f,expect):
    f={**f,'case_scope:'+k:True}
    assert disposition(C[k],f)==expect,(k,expect,disposition(C[k],f))
base=closed_profile([])
check_case('R7-F04-D4-T01-QUEUE-RESERVE',base,'SELECTED_UNBOUND')
for val in (False,None):
    check_case('R7-F08-D1-T02-DEVICE-MISSING',{**base,'DEVICE':val,'PLATFORM_IO':False},'SELECTED_UNBOUND')
    check_case('R7-F01-D2-T02-ISA-FALLBACK',{**base,'ISA_EXTENSION':val},'SELECTED_UNBOUND')
check_case('R7-F02-D3-T01-CPU-STREAM',closed_profile(['GRAPH_CPU']),'CONFIG_CONFLICT')
check_case('R7-F02-D3-T01-CPU-STREAM',closed_profile(['GRAPH_CPU','GRAPH_CPU_STREAM']),'SELECTED_UNBOUND')
check_case('R7-F05-D4-T02-POWER-LOSS',closed_profile(['COLD_ANON']),'CONFIG_CONFLICT')
check_case('R7-F05-D4-T02-POWER-LOSS',closed_profile(['DURABLE_ROOT']),'SELECTED_UNBOUND')
check_case('R7-F05-D4-T02-POWER-LOSS',{**base,'DURABLE_ROOT':None},'NOT_RUN')
hard=[('F03-D4.2','F05-D4.2'),('F03-D4.2','F08-D2.1'),('F03-D4.2','F12-D2.2'),('F05-D4.2','F12-D2.2'),('F02-D3.2','F08-D1.2'),('F02-D3.2','F03-D3.1'),('F02-D3.2','F08-D2.2'),('F02-D3.2','F12-D4.3'),('F04-D3.3','F02-D3.1')]
for src,dst in hard:
    e=next(x for x in S[src]['contracts'] if x['slice']==dst)
    for x in (True,False,None):
        f={name:True for name in names};f['actual_consumes:'+src+':'+dst]=x
        assert eval3(e['when'],f) is True
# Conditional target absence cannot suppress a consumed dependency.
optional=next((s,e) for s in S.values() for e in s['contracts'] if e['necessity']=='CONDITIONAL_DIRECT_CONSUMPTION')
s,e=optional; f={name:True for name in names};f['actual_consumes:'+s['key']+':'+e['slice']]=True
assert eval3(e['when'],f) is True
# finite arithmetic check not a formal model proof
cases=0
for cap in range(11):
    for p in range(cap+1):
        for a in range(cap-p+1):
            for q in range(cap-p-a+1):
                for d in range(cap+2):
                    assert (p+a+q+d<=cap)==(d<=cap-p-a-q);cases+=1
assert 8+4>10 and not 8<=6 and 8<=10
assert (2+3+1+2)==8 # illustrative committed U: 3 ordinary + 1 active remaining + 2 debt, S=2
def metric_state(scope,observed):
    return 'NOT_RUN' if scope is None else 'N/A_REQUIRES_SOURCE' if not scope else 'MEASURABLE_CANDIDATE' if observed else 'NOT_MEASURABLE'
assert metric_state(True,False)=='NOT_MEASURABLE' and metric_state(False,False)=='N/A_REQUIRES_SOURCE'
assert all(m['required_in_scope'] is True and 'observability' in m and 'actual_relevant_observation' not in json.dumps(m['scope']) for m in B)
def tpot(t):return (t[-1]-t[0])/(len(t)-1) if len(t)>=2 else None
def itl(t):return [b-a for a,b in zip(t,t[1:])]
assert tpot([15]) is None and itl([15])==[] and tpot([15,20,30])==7.5 and itl([15,20,30])==[5,10]
enroll,park,wake,runnable,run,terminal=10,12,21,23,30,32
assert (terminal-enroll,run-park,runnable-wake,run-runnable)==(22,18,2,7)
assert math.ceil(.99*3)==3 and metric_state(True,False)=='NOT_MEASURABLE'
assert all(m['stage']=='M2' for m in B if m['metric_id'] in ['B01.refault','B01.cold_bytes','B01.media_bytes'])
for p in P.glob('modules/*.md'):
    t=p.read_text();assert '**R7.10 唯一实施入口' in t
    for line in t.splitlines():
        if '现行实施索引' in line:assert 'r710_effective_slices' in line and 'r710_selection_contract' in line
assert len(list(P.glob('modules/*.md')))==15
hist='HISTORICAL_UNAVAILABLE'
ap=argparse.ArgumentParser(description='Offline R7.10 design index self-check (not a runtime or formal gate).')
ap.add_argument('historical_dir',nargs='?',help='exact extracted R7.9 design directory (the 10 historical CSVs)')
ap.add_argument('--require-historical',action='store_true',help='exit 2 when the R7.9 comparison cannot run')
args=ap.parse_args()
if args.historical_dir is not None:
    old=pathlib.Path(args.historical_dir)
    assert old.is_dir(),old
    assert old.resolve()!=P.resolve(),'historical input must be the R7.9 extraction, not this R7.10 tree'
    r79=json.loads((P/'manifest.json').read_text(encoding='utf-8'))['r79_static_check']['historical_rows_preserved']
    for n in ['implementation_map','cross_module_cases','verification_matrix','interface_catalog','profile_parameters','benchmark_profiles','requirements_traceability','audit_closure_matrix','interface_cases','interface_reuse']:
        oldrows=rows(n,old);newrows=rows(n)
        assert len(oldrows)==r79[n+'.csv'],(n,len(oldrows),r79[n+'.csv'])
        assert len(newrows)>=len(oldrows)
        for a,b in zip(oldrows,newrows):assert all(b[k]==v for k,v in a.items()),(n,next(iter(a)))
    hist='ALL_HISTORICAL_CSV_ROWS_AND_FIELDS_PRESERVED'
else:
    declared=json.loads((P/'manifest.json').read_text(encoding='utf-8'))['r710_static_check']['summary']['historical_preservation']
    stored=json.loads((P/'r710_static_evidence.json').read_text(encoding='utf-8'))['historical_preservation']
    assert declared==hist==stored,('historical declaration must be HISTORICAL_UNAVAILABLE without R7.9 input',declared,stored)
blocker=None if hist=='ALL_HISTORICAL_CSV_ROWS_AND_FIELDS_PRESERVED' else 'OWNER_BLOCKED_R7_9_EXTRACTED_DIRECTORY_NOT_PROVIDED'
evidence={'status':'STATIC_DESIGN_SELF_CHECK_PASS','runtime':'NOT_RUN','formal_verdict':False,'independent_review':'PENDING','historical_preservation':hist,'historical_blocker':blocker,'historical_input':args.historical_dir,'configs':report,'prior_by_admission':dict(prior),'exit_by_producer':dict(exitc),'capacity_integer_cases':cases,'field_count':len(fields),'metric_count':len(B),'configuration_stage_combinations':matrix_count,'checks':['case intent/feature counterexamples','9 mandatory edges cannot be disabled','proof roles and counts','RF planned activation','field uniqueness and binding','capacity algebra and lower bound counterexample','measurements timing/scope fixtures','15 current entry anchors']}
print(json.dumps(evidence,ensure_ascii=False,indent=2))
if args.require_historical and hist!='ALL_HISTORICAL_CSV_ROWS_AND_FIELDS_PRESERVED':
    print('HISTORICAL_UNAVAILABLE: exact R7.9 extracted directory is required; refusing to claim historical preservation',file=sys.stderr)
    sys.exit(2)
