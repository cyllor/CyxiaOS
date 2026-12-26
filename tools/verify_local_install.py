"""Exercise real EFI Block I/O, cold boot and framed UART on disposable raw disks."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import select
import subprocess
import tempfile
import time

import local_install as installer
import storage


def digest(path):
    with path.open('rb') as source:
        return hashlib.file_digest(source, 'sha256').hexdigest()


def run(args, steps):
    decoder = installer.Console()
    log = bytearray()
    with subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          bufsize=0) as proc:
        try:
            start = 0
            for marker, reply in steps:
                deadline = time.monotonic() + 35
                while marker not in log[start:]:
                    left = deadline - time.monotonic()
                    if left <= 0 or not select.select([proc.stdout], [], [], left)[0]:
                        raise TimeoutError(f'missing {marker!r}: {log[-600:]!r}')
                    chunk = os.read(proc.stdout.fileno(), 65536)
                    if not chunk or len(log) > 1024 * 1024:
                        raise RuntimeError(f'UART ended or overflowed: {log[-600:]!r}')
                    log.extend(decoder.feed(chunk))
                start = log.index(marker, start) + len(marker)
                for offset in range(0, len(reply), 8):
                    proc.stdin.write(reply[offset:offset + 8])
                    time.sleep(.02)
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
    print(log[log.find(b'CyxiaOS'):].decode(errors='replace'), flush=True)
    return bytes(log)


def verify(manifest, firmware, shell, root):
    image = Path(manifest['image'])
    expected = manifest['sha256']
    if digest(image) != expected['media']:
        raise ValueError('media identity mismatch')
    disk = root / 'target.raw'
    installer.create_disk(disk)
    install = installer.qemu_args(firmware, disk, image)
    prompt = b'alone to cancel: '
    baseline = digest(disk)
    run(install, [(prompt, b'INSTALL 2\r'), (b'\r\nINSTALL_OK\r\n', b'')])
    if digest(disk) != expected['system']:
        raise ValueError('installed bytes differ from the system image')
    # No installation media or external kernel supplied on subsequent boots.
    if shell:
        data = storage.create_disk(root / 'data.raw')
        boot = installer.qemu_args(firmware, disk, data=data)
        run(boot, [(b'STORAGE_EMPTY', b''), (b'cyxia:/> ', b'write /proof local-boot\r'),
                   (b'cyxia:/> ', b'storage checkpoint\r'),
                   (b'STORAGE_DURABLE generation=1', b'')])
        run(boot, [(b'STORAGE_RECOVERED generation=1', b''),
                   (b'cyxia:/> ', b'cat /proof\r'), (b'local-boot\r\n', b'')])
    else:
        boot = installer.qemu_args(firmware, disk)
        run(boot, [(b'SMP_BOOT_OK a=4 b=15 c=0', b''),
                   (b'reason=missing_startup_authority command=status', b'status\n'),
                   (b'V020_RESIDENT_STATUS a=15 b=0', b'')])

    run(install, [(b'REFUSED: disk contains data', b''), (b'INSTALL_STOPPED', b'')])
    if digest(disk) != expected['system']:
        raise ValueError('boot or reinstall modified the system disk')
    disk.unlink()
    installer.create_disk(disk)
    run(install, [(prompt, b'INSTALL 1\r'), (b'CANCELLED', b''), (b'INSTALL_STOPPED', b'')])
    if digest(disk) != baseline:
        raise ValueError('cancel modified target')
    with disk.open('r+b') as stream:
        stream.seek(-1, os.SEEK_END)
        stream.write(b'!')
    occupied = digest(disk)
    run(install, [(b'REFUSED: disk contains data', b''), (b'INSTALL_STOPPED', b'')])
    if digest(disk) != occupied or digest(image) != expected['media']:
        raise ValueError('unexpected write to occupied disk or source')

    # Fail a write after the FAT and directory sectors, before publishing LBA 0.
    fault_disk = root / 'fault.raw'
    installer.create_disk(fault_disk)
    fault = installer.qemu_args(firmware, fault_disk, image)
    index = fault.index('-blockdev', fault.index('-blockdev') + 1) + 1
    backend = json.loads(fault[index])
    backend['file'] = {
        'driver': 'blkdebug', 'image': backend['file'],
        'inject-error': [{'event': 'write_aio', 'sector': 3073, 'errno': 5, 'once': True}],
    }
    fault[index] = json.dumps(backend)
    run(fault, [(prompt, b'INSTALL 2\r'), (b'FAILED: disk state unknown', b''),
                (b'INSTALL_STOPPED', b'')])
    with fault_disk.open('rb') as partial:
        if any(partial.read(512)) or not any(partial.read()):
            raise ValueError('expected partial data with unpublished partition table')
    print('PASS: installation, independent boot, command, reinstall refusal, cancel, occupied tail, write failure')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('manifest', type=Path, help='stdout JSON from local_install.py build')
    parser.add_argument('--firmware', type=Path)
    parser.add_argument('--shell', action='store_true')
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='cyxia-verify-') as tmp:
        verify(json.loads(args.manifest.read_text()), installer.firmware_path(args.firmware),
               args.shell, Path(tmp))
