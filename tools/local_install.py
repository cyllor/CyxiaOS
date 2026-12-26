"""Build UEFI installation media and run it on the AArch64 virt reference board."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import select
import shutil
import struct
import subprocess
import sys
import tempfile
import termios
import tty
import zlib

from build import build
from check_elf import boot_profile, inspect_elf
from doctor import llvm_dir
from transport import FrameDecoder

SOURCE = Path(__file__).resolve().parent / 'installer'
DISK_BYTES = 32 * 1024**2
FIRST_LBA = 2048
SECTOR = 512


def mbr():
    block = bytearray(SECTOR)
    struct.pack_into('<B3sB3sII', block, 446, 0, b'\xfe\xff\xff', 0xef,
                     b'\xfe\xff\xff', FIRST_LBA, DISK_BYTES // SECTOR - FIRST_LBA)
    block[-2:] = b'\x55\xaa'
    return bytes(block)


def create_disk(path):
    with path.open('xb') as disk:
        disk.truncate(DISK_BYTES)


def prepare_target(media, disk):
    """Avoid handing existing user data to a writable VM, even on firmware fallback."""
    if media.is_symlink() or not media.is_file() or media.stat().st_size != DISK_BYTES:
        raise ValueError('expected a 32 MiB installation image')
    with media.open('rb') as stream:
        if stream.read(SECTOR) != mbr():
            raise ValueError('unexpected installation partition table')
        stream.seek(FIRST_LBA * SECTOR + 43)
        if stream.read(11) != b'CYXINSTALL ':
            raise ValueError('expected CyxiaOS installer media')
    if not os.path.lexists(disk):
        create_disk(disk)
        return
    if disk.is_symlink() or not disk.is_file() or disk.samefile(media):
        raise ValueError('use a separate regular raw file for the target')
    size = disk.stat().st_size
    if size % SECTOR or not DISK_BYTES <= size <= 1024**3:
        raise ValueError('target must be sector aligned and 32 to 1024 MiB')
    with disk.open('rb') as stream:
        while chunk := stream.read(1024**2):
            if chunk.count(0) != len(chunk):
                raise ValueError('target contains data; choose a new empty raw file')


def kernel_payload(raw):
    layout = inspect_elf(raw)
    if boot_profile(raw)['ram_mib'] != 256:
        raise ValueError('expected 256 MiB virt kernel')
    base = layout['entry']
    end = max(s['pa'] + s['mem'] for s in layout['loads'])
    data = bytearray(end - base)
    for segment in layout['loads']:
        start = segment['pa'] - base
        offset, size = segment['offset'], segment['size']
        data[start:start + size] = raw[offset:offset + size]
    return bytes(data).rstrip(b'\0'), (len(data) + 4095) // 4096


def application(work, name, payload, *defines, support=()):
    (work / 'payload.bin').write_bytes(payload)
    (work / 'payload.s').write_text(
        '.section .rdata,"dr"\n.balign 16\n.globl payload\npayload:\n.incbin "payload.bin"\n')
    cc = ['clang', '--target=aarch64-pc-windows-msvc', '-c']
    subprocess.run([*cc, 'payload.s', '-o', 'payload.obj'], cwd=work, check=True)
    cflags = ['-Os', '-ffreestanding', '-fno-stack-protector', '-Wall', '-Wextra', '-Werror']
    subprocess.run([*cc, *cflags, f'-DPAYLOAD_SIZE={len(payload)}',
                    f'-DPAYLOAD_CRC={zlib.crc32(payload)}U', *defines,
                    SOURCE / (name + '.c'), '-o', 'app.obj'], cwd=work, check=True)
    objects = []
    for source in support:
        obj = source.stem + '.obj'
        flags = [*cflags, *defines] if source.suffix == '.c' else []
        subprocess.run([*cc, *flags, source, '-o', obj], cwd=work, check=True)
        objects.append(obj)
    subprocess.run([llvm_dir() / 'rust-lld', '-flavor', 'link', '/machine:arm64',
                    '/subsystem:efi_application', '/entry:efi_main', '/nodefaultlib',
                    '/timestamp:0', '/out:BOOTAA64.EFI', 'app.obj', 'payload.obj', *objects],
                   cwd=work, check=True)


def partitioned_image(work, label):
    fat = work / 'esp.fat'
    sectors = DISK_BYTES // SECTOR - FIRST_LBA
    subprocess.run(['mformat', '-i', fat, '-C', '-T', str(sectors),
                    '-H', str(FIRST_LBA), '-v', label, '::'], check=True)
    subprocess.run(['mmd', '-i', fat, '::EFI', '::EFI/BOOT'], check=True)
    subprocess.run(['mcopy', '-i', fat, work / 'BOOTAA64.EFI', '::EFI/BOOT/'], check=True)
    data = fat.read_bytes()
    fat.unlink()
    if len(data) != sectors * SECTOR:
        raise ValueError('unexpected EFI partition size')
    return mbr().ljust(FIRST_LBA * SECTOR, b'\0') + data


def package(raw, output, shell=False):
    kernel, pages = kernel_payload(raw)
    with tempfile.TemporaryDirectory(prefix='cyxia-media-') as tmp:
        work = Path(tmp)
        application(work, 'boot', kernel, f'-DKERNEL_PAGES={pages}')
        system = partitioned_image(work, 'CYXIAOS')
        # The target is verified entirely zero. Omit only trailing zero sectors.
        used = (len(system.rstrip(b'\0')) + SECTOR - 1) // SECTOR
        application(work, 'install', system[:used * SECTOR],
                    f'-DDISK_SECTORS={DISK_BYTES // SECTOR}', f'-DSHELL_PROFILE={int(shell)}')
        media = partitioned_image(work, 'CYXINSTALL')
    with output.open('xb') as stream:
        stream.write(media)
    return {name: hashlib.sha256(data).hexdigest()
            for name, data in [('kernel', raw), ('system', system), ('media', media)]}


def qemu_args(firmware, disk, media=None, data=None):
    args = ['qemu-system-aarch64', '-machine',
            'virt-10.2,gic-version=2,secure=off,virtualization=off',
            '-cpu', 'cortex-a53', '-accel', 'tcg', '-smp', '4', '-m', '256M',
            '-bios', str(firmware), '-display', 'none', '-monitor', 'none',
            '-serial', 'stdio', '-nic', 'none', '-no-reboot']
    if media and media.samefile(disk):
        raise ValueError('installer and target must be distinct')
    if data and (media or data.samefile(disk) or data.stat().st_size != 2 * 1024**2):
        raise ValueError('use a separate 2 MiB checkpoint disk at boot only')
    for slot, path in [(1, media), (2, disk), (3, data)]:
        if path is None:
            continue
        if path.is_symlink() or not path.is_file():
            raise ValueError('use regular raw files only')
        node = f'disk{slot}'
        # PCI keeps firmware boot media separate from the native MMIO data driver.
        backend = dict(driver='raw', file=dict(driver='file', filename=str(path.resolve())),
                       **{'node-name': node, 'read-only': slot == 1 or (slot == 2 and not media)})
        if slot == 3:
            args += ['-global', 'virtio-mmio.force-legacy=false']
            device = f'virtio-blk-device,drive={node}'
        else:
            device = f'virtio-blk-pci,drive={node},addr={slot},bootindex={slot}'
        args += ['-blockdev', json.dumps(backend), '-device', device]
    return args


def firmware_path(explicit):
    if explicit:
        return explicit.resolve(strict=True)
    binary = shutil.which('qemu-system-aarch64')
    if binary:
        path = Path(binary).resolve().parents[1] / 'share/qemu/edk2-aarch64-code.fd'
        if path.is_file():
            return path
    raise ValueError('specify --firmware /path/to/edk2-aarch64-code.fd')


class Console:
    """UEFI emits plain serial text. Only the kernel emits CYX1 frames."""
    def __init__(self):
        self.decoder = FrameDecoder()
        self.pending = b''
        self.framed = False

    def feed(self, chunk):
        prefix = b''
        if not self.framed:
            chunk = self.pending + chunk
            index = chunk.find(b'CYX1')
            if index < 0:
                keep = next(n for n in (3, 2, 1, 0) if chunk.endswith(b'CYX1'[:n]))
                self.pending = chunk[len(chunk) - keep:]
                return chunk[:len(chunk) - keep]
            self.framed = True
            prefix, chunk = chunk[:index], chunk[index:]
        decoded = b''.join(self.decoder.feed(chunk))
        if self.decoder.corrupt or self.decoder.loss:
            raise ValueError('corrupt or missing kernel UART frame')
        return prefix + decoded


def interactive(args, installing):
    print('Ctrl+] exits QEMU. Do not interrupt disk writes.', flush=True)
    saved = termios.tcgetattr(sys.stdin)
    console = Console()
    tail = b''
    with subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0) as proc:
        try:
            tty.setraw(sys.stdin)
            while True:
                ready = select.select([proc.stdout, sys.stdin], [], [])[0]
                if proc.stdout in ready:
                    chunk = os.read(proc.stdout.fileno(), 65536)
                    if not chunk:
                        raise RuntimeError('QEMU closed the console')
                    output = console.feed(chunk)
                    sys.stdout.buffer.write(output)
                    sys.stdout.buffer.flush()
                    tail = (tail + output)[-256:]
                    if installing:
                        if b'\r\nINSTALL_OK\r\n' in tail:
                            return 0
                        if b'\r\nINSTALL_STOPPED\r\n' in tail:
                            return 1
                if sys.stdin in ready:
                    keys = os.read(sys.stdin.fileno(), 8)
                    if not keys or b'\x1d' in keys:
                        return int(installing)
                    proc.stdin.write(keys)
        finally:
            termios.tcsetattr(sys.stdin, termios.TCSADRAIN, saved)
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    make = commands.add_parser('build', help='build a new UEFI installation image')
    make.add_argument('output', type=Path)
    make.add_argument('--shell', action='store_true', help='use the legacy interactive shell profile')
    install = commands.add_parser('install', help='boot the installer and attach a local raw disk')
    install.add_argument('media', type=Path)
    boot = commands.add_parser('boot', help='start from an installed disk without installation media')
    boot.add_argument('--data', type=Path, help='separate shell checkpoint disk from storage.py')
    for command in (install, boot):
        command.add_argument('disk', type=Path)
        command.add_argument('--firmware', type=Path)
    args = parser.parse_args()
    try:
        if args.command == 'build':
            if os.path.lexists(args.output):
                raise FileExistsError(f'output exists: {args.output}')
            args.output.parent.mkdir(parents=True, exist_ok=True)
            elf = build('release', selftest=False, legacy_shell=args.shell)
            hashes = package(elf.read_bytes(), args.output, args.shell)
            print(json.dumps(dict(image=str(args.output), sha256=hashes), indent=2))
            return 0
        if not sys.stdin.isatty():
            parser.error('use an interactive terminal')
        firmware = firmware_path(args.firmware)
        media = getattr(args, 'media', None)
        if media:
            prepare_target(media, args.disk)
            print(f'PCI 00:02.0 = {args.disk.absolute()} ({args.disk.stat().st_size} bytes)')
        argv = qemu_args(firmware, args.disk, media, getattr(args, 'data', None))
        return interactive(argv, media is not None)
    except (ValueError, OSError, RuntimeError, subprocess.SubprocessError) as error:
        parser.error(str(error))


if __name__ == '__main__':
    sys.exit(main())
