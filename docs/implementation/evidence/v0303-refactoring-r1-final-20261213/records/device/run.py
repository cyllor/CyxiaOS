import hashlib,json,os,subprocess,sys,time
from pathlib import Path
root=Path("/workspace/scratch/c52dad881bbf/device-refactor")
out=Path(__file__).resolve().parent
label=sys.argv[1];command=sys.argv[2:]
bin="/workspace/scratch/e6d5d3d36ad5/rt-tools/rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin"
env=os.environ.copy()
env.update(PATH=bin+":"+env["PATH"],RUSTC=bin+"/rustc",RUSTDOC=bin+"/rustdoc",RUSTUP_TOOLCHAIN="1.95.0",CARGO_HOME="/workspace/scratch/e6d5d3d36ad5/rt-tools/cargo",CARGO_TARGET_DIR="/workspace/scratch/c52dad881bbf/targets/device-refactor",CARGO_PROFILE_TEST_DEBUG="0",CARGO_PROFILE_DEV_DEBUG="0",CARGO_INCREMENTAL="0")
files=["crates/driver-virtio/src/lib.rs","crates/driver-virtio/src/transport.rs","crates/driver-virtio/src/transport/reset_tests.rs","crates/driver-virtio/src/block.rs","crates/driver-virtio/src/block/batched.rs","crates/driver-virtio/src/net.rs"]
sha=lambda raw:hashlib.sha256(raw).hexdigest()
identity={"source_head":subprocess.check_output(["git","rev-parse","HEAD"],cwd=root,text=True).strip(),"source_hashes":{p:sha((root/p).read_bytes()) for p in files},"tracked_diff_sha256":sha(subprocess.check_output(["git","diff","--binary"],cwd=root))}
start=time.time()
with (out/(label+".log")).open("w") as log:
 try:
  result=subprocess.run(command,cwd=root,env=env,stdout=log,stderr=subprocess.STDOUT,timeout=180)
  rc=result.returncode
 except subprocess.TimeoutExpired:
  rc=124
receipt={"command":command,"returncode":rc,"elapsed_seconds":round(time.time()-start,3),"source":identity,"log_sha256":sha((out/(label+".log")).read_bytes()),"target":env["CARGO_TARGET_DIR"],"test_debug":"0","incremental":"0"}
(out/(label+".json")).write_text(json.dumps(receipt,indent=2)+"\n")
print(json.dumps(receipt))
print("\n".join((out/(label+".log")).read_text(errors="replace").splitlines()[-24:]))
sys.exit(rc)
