from pathlib import Path
import hashlib,json,os,subprocess,time
root=Path('/workspace/scratch/c52dad881bbf/CyxiaOS');out=Path(__file__).parent
rt=Path('/workspace/scratch/e6d5d3d36ad5/rt-tools');rust=rt/'rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin'
head=subprocess.check_output(['git','rev-parse','HEAD'],cwd=root,text=True).strip()
assert head=='ee79d18ec85ab5f03b4e50828b6f89f0e2430d7f'
cases=['runtime-thread','runtime-continuation','runtime-arena']
plan={'source_commit':head,'source_tree':'f3593b8d84e556e990bbcb57bfa455badff2520b','remote_equivalent_source_commit':'fa72062b96cbd2916b5a9f53f03d233d56f48d1f','cases':cases,'runs_per_case':1,'producer':'tools/native_owner_native_ci.py','purpose':'Frozen first refactoring slices: fixed waits, pipe continuations and arena/Poll target configurations','claims_excluded':['Full Chromium execution','Hardware qualification','All RF groups passed']}
(out/'native-owner-bound-plan.json').write_text(json.dumps(plan,indent=2)+'\n')
env=os.environ.copy();env.update(PATH=str(rust)+':'+env['PATH'],RUSTUP_HOME=str(rt/'rustup'),RUSTUP_TOOLCHAIN='1.95.0',RUSTUP_AUTO_INSTALL='0',CARGO_HOME=str(rt/'cargo'),LD_LIBRARY_PATH=str(rt/'libfdt/usr/lib/x86_64-linux-gnu'),PYTHONDONTWRITEBYTECODE='1',PYTHONPATH='tools:tests/host:.')
rows=[]
for case in cases:
 label='native-owner-bound-'+case
 command=['python','-B','tools/native_owner_native_ci.py','run','--case',case,'--output',str(out/label),'--target-dir',str(out.parent/'targets'/label),'--rustc',str(rust/'rustc'),'--cargo',str(rust/'cargo'),'--clang',str(rt/'native-capacity-followup/clang/bin/clang'),'--qemu',str(rt/'qemu-production-source/build/qemu-system-aarch64'),'--qemu-source',str(rt/'qemu-production-source'),'--expected-commit',head]
 start=time.monotonic()
 with (out/(label+'.log')).open('wb') as log:
  done=subprocess.run(command,cwd=root,env=env,stdout=log,stderr=subprocess.STDOUT)
 record={'case':case,'command':command,'returncode':done.returncode,'elapsed_seconds':round(time.monotonic()-start,3),'source_commit':head,'log_sha256':hashlib.sha256((out/(label+'.log')).read_bytes()).hexdigest()}
 (out/(label+'.json')).write_text(json.dumps(record,indent=2)+'\n');rows.append(record)
 summary=json.loads((out/label/'summary.json').read_text())
 print(json.dumps({'case':case,'returncode':done.returncode,'status':summary.get('status'),'guest_execution':summary.get('guest_execution'),'error':summary.get('error'),'guest_error':summary.get('guest_error')}),flush=True)
(out/'native-owner-bound-results.json').write_text(json.dumps({'plan':plan,'runs':rows},indent=2)+'\n')
raise SystemExit(int(any(r['returncode'] for r in rows)))
