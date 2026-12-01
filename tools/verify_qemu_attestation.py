"""Pinned native QEMU source identity; shared by local and historical runners."""
from pathlib import Path
import subprocess

from doctor import ROOT
from verify_smp import require, sha

PINNED_QEMU_COMMIT='f8ed81651e61d9c2166df6121ce2af0f44f06b3e'
PINNED_QEMU_PATCH_SHA256='b92d2ce14bca13cae43338729de3226c1ad9f469dc9947e1bd5c465d753876fd'
PATCHED_QEMU_SOURCE_SHA256={
    'include/hw/core/cpu.h':'4696335a01617de2504f2ab09dd10dc8c86ec854fecf244aa24e31469d60ced1',
    'cpu-common.c':'5a309695dd5c559b93ce7cf13171b3bdfc4b526092b42e49bbbcabeee22fdf13',
    'accel/tcg/cpu-exec.c':'d49ac54fba75a2ee3fe58792e8bbcd0e4ca8ada5775d5facbccdfcb9bc990b2b',
    'target/arm/cpregs-pmu.c':'f09a95b22f4b67e0d22bffa2523b3055cabe8d2bf943cfb313e5d4fc16364556',
}

def attest_qemu(binary,source=None):
    binary=Path(binary).resolve(strict=True)
    require(binary.is_file(),'qemu-system-aarch64 is missing')
    version=subprocess.check_output([str(binary),'--version'],timeout=10,text=True)
    first=version.splitlines()[0] if version.splitlines() else ''
    clean=('QEMU emulator version 10.2.2','QEMU emulator version 10.2.2 (v10.2.2)')
    if first in clean:
        return {'qemu_version':version,'qemu_sha256':sha(binary),'qemu_pmu_patch_attested':False}
    require(first=='QEMU emulator version 10.2.2 (v10.2.2-dirty)' and source is not None,
            'unverified QEMU version; patched builds require exact source attestation')
    source=Path(source).resolve(strict=True)
    built=(source/'build/qemu-system-aarch64').resolve(strict=True)
    require(sha(binary)==sha(built),'patched QEMU binary is not the attested source build')
    commit=subprocess.check_output(['git','-C',str(source),'rev-parse','HEAD'],timeout=10,text=True).strip()
    require(commit==PINNED_QEMU_COMMIT,'patched QEMU source commit differs')
    status=subprocess.run(['git','-C',str(source),'status','--short','--untracked-files=no'],
                          check=True,capture_output=True,text=True,timeout=10).stdout
    changed={line[3:] for line in status.splitlines() if len(line)>=4 and line[:2]==' M'}
    require(changed==set(PATCHED_QEMU_SOURCE_SHA256) and len(status.splitlines())==len(changed),
            'patched QEMU tracked changes differ')
    subprocess.run(['git','-C',str(source),'diff','--check'],check=True,capture_output=True,timeout=10)
    subprocess.run(['git','-C',str(source),'apply','--reverse','--check',
                    str(ROOT/'tools/qemu/cyxia-per-vcpu-pmu.patch')],
                   check=True,capture_output=True,timeout=10)
    require(sha(ROOT/'tools/qemu/cyxia-per-vcpu-pmu.patch')==PINNED_QEMU_PATCH_SHA256,
            'pinned QEMU patch differs')
    require(all(sha(source/name)==digest for name,digest in PATCHED_QEMU_SOURCE_SHA256.items()),
            'patched QEMU source differs')
    return {'qemu_version':version,'qemu_sha256':sha(binary),'qemu_pmu_patch_attested':True,
            'qemu_source_commit':commit,'qemu_patch_sha256':PINNED_QEMU_PATCH_SHA256,
            'qemu_source_sha256':PATCHED_QEMU_SOURCE_SHA256}
