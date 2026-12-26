import argparse
from pathlib import Path
import subprocess
import tempfile
import cdcf_dpt
from doctor import ROOT,RUST_BIN,TARGET,env,inspect
from check_elf import inspect_elf

def build(profile='dev', selftest=True, *, legacy_shell=False):
    if not inspect()['ready']:
        raise RuntimeError('Pinned environment mismatch; run tools/doctor.py')
    args = [str(RUST_BIN / 'cargo'), 'build', '--offline', '--locked',
            '-p', 'cyxia-kernel', '--bin', 'cyxia-kernel', '--target', TARGET,
            '--message-format=json-render-diagnostics']
    if legacy_shell:
        if selftest:
            raise ValueError('interactive shell cannot run selftests')
        args += ['--no-default-features', '--features', 'legacy-desktop']
    elif selftest:
        args += ['--features', 'selftest']
    if profile == 'release':
        args.append('--release')
    environment = env()
    target_dir = ROOT / environment.get('CARGO_TARGET_DIR', 'target')
    p = target_dir / TARGET / ('release' if profile == 'release' else 'debug') / 'cyxia-kernel'
    with tempfile.TemporaryDirectory(prefix='cyxia-kernel-build-') as directory:
        messages = Path(directory) / 'cargo.jsonl'
        with messages.open('wb') as log:
            subprocess.run(args, cwd=ROOT, env=environment, stdout=log, check=True, timeout=180)
        raw = p.read_bytes()
        inspect_elf(raw)
        receipt = cdcf_dpt.package_receipt(raw, ROOT, cdcf_dpt.compiler(str(RUST_BIN / 'rustc')), messages)
    cdcf_dpt.write_receipt(p.with_suffix('.cdcf.json'), receipt)
    return p
if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('--profile',choices=['dev','release'],default='dev')
    p.add_argument('--production',action='store_true')
    p.add_argument('--arch',choices=['aarch64','x86_64'],default='x86_64')
    p.add_argument('--output',type=Path,help='new x86-64 build evidence directory')
    a=p.parse_args()
    if a.arch=='x86_64':
        if a.production:p.error('x86-64 currently implements the platform selftest; --production is unsupported')
        if a.output is None:p.error('x86-64 requires --output')
        import x86_64
        x86_64.build(a.output,profile=a.profile)
        print(a.output/'kernel.elf')
    else:
        if a.output is not None:p.error('--output is only supported for --arch x86_64')
        print(build(a.profile,not a.production))
