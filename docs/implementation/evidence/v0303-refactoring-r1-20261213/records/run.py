import hashlib,json,os,subprocess,sys,time
from pathlib import Path
root=Path("/workspace/scratch/c52dad881bbf/CyxiaOS")
out=Path(__file__).resolve().parent
label=sys.argv[1];command=sys.argv[2:]
env=os.environ.copy()
bin="/workspace/scratch/e6d5d3d36ad5/rt-tools/rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin"
env.update(PATH=bin+":"+env["PATH"],RUSTC=bin+"/rustc",RUSTDOC=bin+"/rustdoc",RUSTUP_TOOLCHAIN="1.95.0",RUSTUP_HOME="/workspace/scratch/e6d5d3d36ad5/rt-tools/rustup",RUSTUP_AUTO_INSTALL="0",CARGO_HOME="/workspace/scratch/e6d5d3d36ad5/rt-tools/cargo",CARGO_TARGET_DIR=str(out.parent/"targets"/label),PYTHONPATH="tools:tests/host:.",PYTHONDONTWRITEBYTECODE="1")
start=time.time()
with (out/(label+".log")).open("w") as log:
 p=subprocess.run(command,cwd=root,env=env,stdout=log,stderr=subprocess.STDOUT)
result={"command":command,"returncode":p.returncode,"elapsed_seconds":round(time.time()-start,3),"source_head":subprocess.check_output(["git","rev-parse","HEAD"],cwd=root,text=True).strip(),"log_sha256":hashlib.sha256((out/(label+".log")).read_bytes()).hexdigest()}
(out/(label+".json")).write_text(json.dumps(result,indent=2)+"\n")
print(json.dumps(result))
print("\n".join((out/(label+".log")).read_text(errors="replace").splitlines()[-24:]))
sys.exit(p.returncode)
