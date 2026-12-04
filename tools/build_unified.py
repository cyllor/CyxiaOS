#!/usr/bin/env python3
"""Shared readers for historical AArch64 source and build records."""
import json
from pathlib import Path
import subprocess
from doctor import ROOT
from verify_smp import require
import check_v13_preparation_stack as preparation_stack
from build_sources import build_cache_context, cache_artifact, code_source_map as source_snapshot, sha


def code_source_map(source_root=None):
    # Preserve the unified AArch64 checkout contract at its platform boundary.
    return source_snapshot(source_root or ROOT,
        required_sources=('kernel/src/arch/aarch64/smp.rs','crates/arch-aarch64/src/user.rs','Cargo.lock'))


def parse_cargo_build_messages(text):
    executable,out_dir=None,None
    for line in text.splitlines():
        try:message=json.loads(line)
        except json.JSONDecodeError:continue
        if message.get('reason')=='build-script-executed' and 'cyxia-kernel' in message.get('package_id',''):
            out_dir=Path(message['out_dir'])
        if message.get('reason')=='compiler-artifact' and message.get('target',{}).get('name')=='cyxia-kernel' and message.get('executable'):
            executable=Path(message['executable'])
    require(executable is not None and out_dir is not None,'Cargo did not report the kernel executable and actual build output directory')
    return executable,out_dir


def tool_version(argv,environment):
    result=subprocess.run(argv,cwd=ROOT,env=environment,capture_output=True,text=True,timeout=15)
    require(result.returncode==0,'cannot obtain build tool version: '+argv[0])
    return result.stdout.strip()


def preparation_stack_gate(images, output, objdump, environment):
    """Inspect both actual ELFs before issuing a successful build manifest."""
    require(set(images) == {'a', 'b'}, 'preparation stack gate requires both nodes')
    results, failed = {}, []
    for node in ('a', 'b'):
        image = images[node]
        try:
            result = preparation_stack.inspect_elf(image, objdump, environment)
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            result = dict(passed=False, error=str(error), elf=str(image), elf_sha256=sha(image),
                          objdump=objdump, checker_sha256=preparation_stack.CHECKER_SHA256,
                          scope='selected direct preparation calls; not a complete stack proof')
        report = output / f'node-{node}-stack.json'
        report.write_text(json.dumps(result, indent=2) + '\n')
        report.chmod(0o600)
        results[node] = dict(report=report.name, elf_sha256=result['elf_sha256'],
                             peak_bytes=result.get('peak', {}).get('frame_bytes'))
        if not result['passed']:
            failed.append(node)
    require(not failed, 'preparation stack gate failed for node(s) ' + ', '.join(failed))
    return dict(stack_bytes=preparation_stack.STACK_BYTES,
                exception_reserve_bytes=preparation_stack.EXCEPTION_RESERVE,
                checker_sha256=preparation_stack.CHECKER_SHA256, objdump=objdump, nodes=results,
                scope='selected direct preparation calls; not a complete stack proof')


if __name__ == "__main__":
    raise SystemExit("The cluster builder belongs to the matching historical checkout.")
