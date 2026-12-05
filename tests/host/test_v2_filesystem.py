"""Independent disk fixtures exercise the v2 checker without the Rust encoder."""
from pathlib import Path
import hashlib
import json
import shutil
import struct
import sys
import tempfile
import unittest
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'tools'))
from check_v2_filesystem import inspect, crc32c, BLOCK, FIRST_BUSINESS_BLOCK as BUSINESS

UUID = bytes([7]) * 16


def seal(data, offset):
    data[offset:offset + 4] = bytes(4)
    struct.pack_into('<I', data, offset, crc32c(data))
    return data


def node(identity, kind=0, size=0, parent=0, physical=0, sequence=0, generation=1):
    data = bytearray(256)
    struct.pack_into('<IH', data, 0, 0x4359494e, kind)
    struct.pack_into('<QQQH', data, 8, generation, size, sequence, int(size > 0))
    if kind:
        struct.pack_into('<IQ', data, 36, parent, 1)
    if size:
        struct.pack_into('<III', data, 48, 0, physical, (size + 4095) // 4096)
    return seal(data, 252)


def directory_entry(identity, name, generation=1):
    data = bytearray(128)
    name = name.encode()
    struct.pack_into('<IH', data, 0, identity, len(name))
    struct.pack_into('<Q', data, 8, generation)
    data[16:16 + len(name)] = name
    return seal(data, 124)


class SnapshotVolume(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / 'v2.raw'
        with self.path.open('wb') as stream:
            stream.truncate(512 * 1024 * 1024)
        sb = bytearray(BLOCK)
        struct.pack_into('<IHHII', sb, 0, 0x43594653, 2, 112, BLOCK, 131072)
        sb[16:32] = UUID
        struct.pack_into('<3Q13I', sb, 32, 1, 0, 1, 4098, 4102, 4240, 256, 0, 4118, 4119, 4120, 8, 15, 224, 224, 0)
        self.write(0, seal(sb, 108)); self.write(1, sb)
        bitmap = bytearray(16384)
        for block in range(BUSINESS + 2):
            bitmap[block // 8] |= 1 << (block % 8)
        for index in range(4):
            self.write(4098 + index, bitmap[index * BLOCK:(index + 1) * BLOCK])
        table = bytearray().join(node(identity) for identity in range(256))
        table[:256] = node(0, 2, 128, 0, BUSINESS)
        table[256:512] = node(1, 1, BLOCK, 0, BUSINESS + 1, sequence=1)
        table[224 * 256:225 * 256] = node(224, 2, 512, 224, 4240)
        table[225 * 256:226 * 256] = node(225, 1, 64, 224, 4241)
        table[226 * 256:227 * 256] = node(226, 1, parent=224)
        table[227 * 256:228 * 256] = node(227, 1, parent=224)
        table[228 * 256:229 * 256] = node(228, 1, 65536, 224, 8338)
        for index in range(16):
            self.write(4102 + index, table[index * BLOCK:(index + 1) * BLOCK])
        root = bytearray(BLOCK)
        for index, name in enumerate(('.cyxia-boot', '.cyxia-cluster-a', '.cyxia-cluster-b', '.cyxia-snapshot-requests')):
            root[index * 128:(index + 1) * 128] = directory_entry(225 + index, name)
        self.write(4240, root)
        boot = bytearray(BLOCK); boot[:8] = b'CYXBOOT1'; boot[8:24] = UUID
        struct.pack_into('<I', boot, 32, crc32c(boot[:32])); self.write(4241, boot)
        self.write(BUSINESS, directory_entry(1, 'value') + bytes(BLOCK - 128))
        self.write(BUSINESS + 1, b'A' * BLOCK)
        control = bytearray(BLOCK)
        struct.pack_into('<IHH', control, 0, 0x43594643, 2, 256); control[8:24] = UUID
        for offset, value in ((24, 1), (32, 1), (40, 1), (72, 86400 * 10**9), (80, 3600 * 10**9), (88, 21600 * 10**9), (128, 1)):
            struct.pack_into('<Q', control, offset, value)
        struct.pack_into('<I', control, 100, 1); struct.pack_into('<I', control, 228, 1)
        self.write(4118, seal(control, 240))
        catalog = bytearray(BLOCK)
        struct.pack_into('<IHHHHI', catalog, 0, 0x43595343, 2, 512, 448, 8, 0)
        catalog[16:32] = UUID; struct.pack_into('<Q', catalog, 32, 1)
        for slot in range(8):
            struct.pack_into('<I', catalog, 512 + slot * 448 + 4, 1 if slot < 6 else 2)
        self.write(4119, seal(catalog, 40))
        requests = bytearray(BLOCK)
        struct.pack_into('<IHH', requests, 0, 0x43595251, 1, 512); requests[8:24] = UUID
        struct.pack_into('<6I', requests, 24, 64, 512, 16, 128, 1, 512)
        for slot in range(16):
            mark = bytearray(128); struct.pack_into('<IHHI', mark, 0, 0x4359574d, 1, 128, slot)
            struct.pack_into('<Q', mark, 16, 1)
            requests[512 + slot * 128:640 + slot * 128] = seal(mark, 124)
        self.write(8338, seal(requests, 508))
        record = bytearray(512); struct.pack_into('<IHH', record, 0, 0x43594652, 1, 512)
        record = seal(record, 508)
        for index in range(1, 9):
            self.write(8338 + index, record * 8)

    def read(self, block):
        with self.path.open('rb') as stream:
            stream.seek(block * BLOCK); return stream.read(BLOCK)

    def write(self, block, data):
        with self.path.open('r+b') as stream:
            stream.seek(block * BLOCK); stream.write(data)

    def allocate(self, block):
        index = block // (BLOCK * 8)
        data = bytearray(self.read(4098 + index)); offset = block % (BLOCK * 8)
        data[offset // 8] |= 1 << (offset % 8); self.write(4098 + index, data)

    def capture(self, slot=6, snapshot_id=1):
        first = 4120 + slot * 15
        image = b''.join(self.read(4102 + index) for index in range(14))
        for index in range(14):
            self.write(first + 1 + index, image[index * BLOCK:(index + 1) * BLOCK])
        descriptor = bytearray(BLOCK)
        struct.pack_into('<IHH', descriptor, 0, 0x43595352, 2, 128); descriptor[8:24] = UUID
        struct.pack_into('<QI', descriptor, 24, snapshot_id, slot)
        struct.pack_into('<3Q4I', descriptor, 40, 1, 1, 0, 224, 14, first + 1, 0)
        descriptor[80:112] = hashlib.sha256(image).digest(); seal(descriptor, 120)
        self.write(first, descriptor)
        catalog = bytearray(self.read(4119)); at = 512 + slot * 448
        retention_hours = 18 if slot < 3 else 144 if slot < 6 else 1
        struct.pack_into('<II6QIII', catalog, at, 1, 1 if slot < 6 else 2, snapshot_id, 1, 1, 0, 0, retention_hours * 3600 * 10**9, 1, 1, 0)
        struct.pack_into('<QQII', catalog, at + 72, 1, 1, first, first + 1)
        catalog[at + 96:at + 128] = hashlib.sha256(descriptor).digest()
        struct.pack_into('<Q', catalog, at + 128, 1); self.write(4119, seal(catalog, 40))
        control = bytearray(self.read(4118)); struct.pack_into('<Q', control, 40, snapshot_id + 1)
        self.write(4118, seal(control, 240))

    def record(self, kind, lsn, payload, home=0, index=0, count=0, txid=1):
        length = 64 + len(payload); data = bytearray((length + 4095) // 4096 * 4096)
        struct.pack_into('<IHHIIQQQQII', data, 0, 0x43594c47, 1, kind, length, crc32c(payload), txid, lsn, 1, home, index, count)
        struct.pack_into('<I', data, 56, crc32c(data[:64])); data[64:64 + len(payload)] = payload
        return data

    def transaction(self, at, begin, txid, changes, commit=True):
        count = len(changes)
        self.write(at, self.record(1, begin, struct.pack('<IIQ', count, 0, count * BLOCK), txid=txid))
        digest = hashlib.sha256()
        for index, (home, image) in enumerate(changes):
            self.write(at + 1 + index * 2, self.record(2, begin + 1 + index, image, home, index, count, txid))
            digest.update(struct.pack('<Q', home) + image)
        if commit:
            payload = struct.pack('<QQQII', txid, begin, begin + count, count, 0) + digest.digest()
            self.write(at + 1 + count * 2, self.record(3, begin + count + 1, payload, txid=txid))

    def test_fixed_system_capacity_and_pending_garbage_are_distinct(self):
        result = inspect(self.path)
        self.assertEqual(result['format_version'], 2)
        self.assertEqual(result['boot_epoch'], 0)
        self.assertEqual(result['allocated_business_blocks'], 2)
        self.assertEqual(result['garbage_blocks'], 0)
        self.assertNotIn('/.cyxia-boot', result['files'])
        self.allocate(BUSINESS + 20)
        self.assertEqual(inspect(self.path)['garbage_blocks'], 1)

    def test_cow_snapshot_retains_old_content_while_live_inode_changes(self):
        self.capture()
        self.allocate(BUSINESS + 2); self.write(BUSINESS + 2, b'B' * BLOCK)
        table = bytearray(self.read(4102)); table[256:512] = node(1, 1, BLOCK, 0, BUSINESS + 2, sequence=2)
        self.write(4102, table)
        result = inspect(self.path)
        self.assertEqual(result['files']['/value']['sha256'], hashlib.sha256(b'B' * BLOCK).hexdigest())
        self.assertEqual(result['snapshots'][0]['files']['/value']['sha256'], hashlib.sha256(b'A' * BLOCK).hexdigest())
        self.assertEqual(result['reachable_business_blocks'], 3)
        self.assertEqual(result['garbage_blocks'], 0)

    def test_g1_export_keeps_live_and_historical_versions_and_watermarks(self):
        from v020_g1_export_v2 import export_volume

        self.capture()
        self.write(BUSINESS + 2, b'B' * BLOCK)
        table = bytearray(self.read(4102))
        table[256:512] = node(1, 1, BLOCK, 0, BUSINESS + 2, sequence=2)
        bitmap = bytearray(self.read(4098))
        bitmap[(BUSINESS + 2) // 8] |= 1 << ((BUSINESS + 2) % 8)
        system_inodes = bytearray(self.read(4116))
        system_inodes[256:512] = node(225, 1, 64, 224, 4241, sequence=6)
        boot = bytearray(self.read(4241))
        struct.pack_into('<Q', boot, 24, 6)
        struct.pack_into('<I', boot, 32, crc32c(boot[:32]))
        requests = bytearray(self.read(8338))
        watermark = bytearray(requests[512:640])
        struct.pack_into('<QQ', watermark, 16, 4, 9)
        requests[512:640] = seal(watermark, 124)
        records = bytearray(self.read(8339))
        pending = bytearray(records[:512])
        struct.pack_into('<IH', pending, 8, 1, 0x20)
        struct.pack_into('<16sIQQ', pending, 16, UUID, 0, 4, 9)
        records[:512] = seal(pending, 508)
        self.transaction(2, 1, 1, [(4102, table), (4098, bitmap), (4116, system_inodes),
                                   (4241, boot), (8338, seal(requests, 508)), (8339, records)])
        before = self.path.stat()
        output = self.path.with_name('export.zip')

        report = export_volume(self.path, output)
        with zipfile.ZipFile(output) as archive:
            manifest = json.loads(archive.read('manifest.json'))
            live = manifest['live']['files']['/value']
            snapshot = manifest['snapshots'][0]
            historic = snapshot['files']['/value']
            self.assertEqual((live['durable_write_seq'], historic['durable_write_seq']), (2, 1))
            self.assertEqual(archive.read(f"objects/{live['sha256']}"), b'B' * BLOCK)
            self.assertEqual(archive.read(f"objects/{historic['sha256']}"), b'A' * BLOCK)
            self.assertNotEqual(manifest['live']['logical_tree_sha256'], snapshot['logical_tree_sha256'])
            self.assertEqual(snapshot['retain_until_ns'], 3600 * 10**9)
            self.assertEqual(manifest['slot_generations'], [0, 0, 0, 0, 0, 0, 1, 0])
            self.assertEqual(manifest['request_watermarks'][0], {'slot': 0, 'generation': 4, 'issued_hi': 9})
            self.assertEqual(manifest['boot_epoch'], 6)
            self.assertEqual(manifest['volume']['last_commit_lsn'], 8)
            self.assertEqual(manifest['request_records'], [
                {'index': 0, 'state': 1, 'operation': 0x20, 'client_slot': 0,
                 'client_generation': 4, 'request_seq': 9}])
            self.assertEqual(archive.read('legacy/requests.bin')[:2 * BLOCK], requests + records)
        self.assertEqual(struct.unpack_from('<Q', self.read(4241), 24)[0], 0)
        self.assertEqual(report['source_sha256'], manifest['source_sha256'])
        self.assertEqual((self.path.stat().st_ino, self.path.stat().st_mtime_ns), (before.st_ino, before.st_mtime_ns))
        digest = hashlib.sha256(output.read_bytes()).digest()
        with self.assertRaises(FileExistsError):
            export_volume(self.path, output)
        self.assertEqual(hashlib.sha256(output.read_bytes()).digest(), digest)

    def test_g1_export_binds_hash_and_replay_to_same_open_source(self):
        from contextlib import contextmanager
        from unittest.mock import patch
        import v020_g1_export_v2 as exporter

        alternate = self.path.with_name('alternate.raw')
        # Copy only nonzero fixture pages; the remaining sparse bytes are zero.
        with self.path.open('rb') as original, alternate.open('wb') as other:
            for offset in range(0, 512 * 1024 * 1024, 1024 * 1024):
                chunk = original.read(1024 * 1024)
                if chunk.strip(b'\0'):
                    other.seek(offset)
                    other.write(chunk)
            other.truncate(512 * 1024 * 1024)
        with alternate.open('r+b') as other:
            other.seek((BUSINESS + 1) * BLOCK)
            other.write(b'B' * BLOCK)
        source = self.path.with_name('source.raw')
        source.symlink_to(self.path)
        output = self.path.with_name('export.zip')
        replay = exporter.legacy.committed_volume

        @contextmanager
        def swap_during_replay(path, **kwargs):
            source.unlink()
            source.symlink_to(alternate)
            try:
                with replay(path, **kwargs) as committed:
                    yield committed
            finally:
                source.unlink()
                source.symlink_to(self.path)

        with self.path.open('rb') as original:
            expected = hashlib.file_digest(original, 'sha256').hexdigest()
        with patch.object(exporter.legacy, 'committed_volume', swap_during_replay):
            exporter.export_volume(source, output)
        with zipfile.ZipFile(output) as archive:
            manifest = json.loads(archive.read('manifest.json'))
            self.assertEqual(manifest['source_sha256'], expected)
            payload = manifest['live']['files']['/value']['sha256']
            self.assertEqual(archive.read(f'objects/{payload}'), b'A' * BLOCK)
        self.assertEqual(source.resolve(), self.path.resolve())

    def test_g1_export_rejects_changed_open_source_before_publication(self):
        from contextlib import contextmanager
        from unittest.mock import patch
        import v020_g1_export_v2 as exporter

        output = self.path.with_name('export.zip')
        replay = exporter.legacy.committed_volume

        @contextmanager
        def mutate_after_replay(path, **kwargs):
            with replay(path, **kwargs) as committed:
                yield committed
            self.write(BUSINESS + 1, b'B' * BLOCK)

        with patch.object(exporter.legacy, 'committed_volume', mutate_after_replay):
            with self.assertRaisesRegex(ValueError, 'legacy source changed during export'):
                exporter.export_volume(self.path, output)
        self.assertFalse(output.exists())

    def test_g1_export_refuses_mixed_media_without_publishing_an_archive(self):
        from v020_g1_export_v2 import export_volume

        incompatible = bytearray(self.read(1))
        struct.pack_into('<H', incompatible, 4, 1)
        self.write(1, seal(incompatible, 108))
        output = self.path.with_name('export.zip')
        with self.assertRaisesRegex(ValueError, 'v2 superblock pair'):
            export_volume(self.path, output)
        self.assertFalse(output.exists())

    def test_g1_export_rejects_discontinuous_superblock_lineage(self):
        from v020_g1_export_v2 import export_volume

        self.checkpointed_history()
        good = self.read(1)
        older = self.read(0)
        output = self.path.with_name('lineage.zip')
        # Valid CRCs and adjacent generation are insufficient when the
        # journal epoch skips a value. Check both physical copy orderings.
        for reverse in (False, True):
            with self.subTest(reverse=reverse):
                broken = bytearray(good)
                struct.pack_into('<Q', broken, 48, 3)
                broken = seal(broken, 108)
                self.write(int(reverse), older)
                self.write(1 - int(reverse), broken)
                before = self.path.stat()
                try:
                    with self.assertRaisesRegex(ValueError, 'v2 superblock pair'):
                        export_volume(self.path, output)
                    self.assertFalse(output.exists())
                    self.assertEqual(self.path.stat().st_mtime_ns, before.st_mtime_ns)
                    self.assertEqual(self.read(int(reverse)), older)
                    self.assertEqual(self.read(1-int(reverse)), broken)
                finally:
                    output.unlink(missing_ok=True)
        self.write(0, older)
        self.write(1, good)
        self.assertEqual(export_volume(self.path, output)['status'], 'EXPORTED')

    def test_g1_export_rejects_verified_newer_epoch_anywhere_in_redo(self):
        from v020_g1_export_v2 import export_volume

        self.checkpointed_history()
        image = self.read(4102)
        digest = hashlib.sha256(struct.pack('<Q', 4102) + image).digest()
        cases = ((1, 5, struct.pack('<IIQ', 1, 0, BLOCK), 0, 0, 0),
                 (2, 6, image, 4102, 0, 1),
                 (3, 7, struct.pack('<QQQII', 1, 5, 6, 1, 0) + digest, 0, 0, 0))
        for at in (2, 4095):
            for kind, lsn, payload, home, index, count in cases:
                with self.subTest(block=at, kind=kind):
                    record = self.record(kind, lsn, payload, home, index, count)
                    struct.pack_into('<Q', record, 32, 3)
                    record[56:60] = bytes(4)
                    struct.pack_into('<I', record, 56, crc32c(record[:64]))
                    self.write(at, record)
                    before = self.path.stat()
                    output = self.path.with_name(f'export-{at}-{kind}.zip')
                    try:
                        with self.assertRaisesRegex(ValueError, 'newer log epoch'):
                            export_volume(self.path, output)
                        self.assertFalse(output.exists())
                        self.assertEqual(self.path.stat().st_mtime_ns, before.st_mtime_ns)
                        self.assertEqual(self.read(at), record[:BLOCK])
                    finally:
                        self.write(at, bytes(len(record)))

    def test_g1_export_rejects_ambiguous_newer_epoch_but_keeps_older_residue(self):
        from v020_g1_export_v2 import export_volume

        self.checkpointed_history()
        residue = self.record(1, 1, struct.pack('<IIQ', 1, 0, BLOCK))
        self.write(2, residue)
        good = self.path.with_name('old-residue.zip')
        self.assertEqual(export_volume(self.path, good)['status'], 'EXPORTED')
        suspect = bytearray(residue)
        struct.pack_into('<Q', suspect, 32, 3)
        suspect[56:60] = bytes(4)
        struct.pack_into('<I', suspect, 56, crc32c(suspect[:64]))
        suspect[64] ^= 1  # Header remains valid; payload CRC is now wrong.
        self.write(4097, suspect)
        refused = self.path.with_name('ambiguous.zip')
        with self.assertRaisesRegex(ValueError, 'ambiguous newer log epoch'):
            export_volume(self.path, refused)
        self.assertFalse(refused.exists())
        self.assertEqual(self.read(4097), suspect)

    def test_g1_export_rejects_unattributed_damaged_redo_headers(self):
        from v020_g1_export_v2 import export_volume

        self.checkpointed_history()
        for at in (2, 4097):
            for offset in (0, 4, 6):  # magic, version, kind
                with self.subTest(block=at, identity_offset=offset):
                    suspect = self.record(1, 5, struct.pack('<IIQ', 1, 0, BLOCK))
                    struct.pack_into('<Q', suspect, 32, 3)
                    suspect[56:60] = bytes(4)
                    struct.pack_into('<I', suspect, 56, crc32c(suspect[:64]))
                    suspect[offset] ^= 0x80
                    self.write(at, suspect)
                    before = self.path.stat()
                    output = self.path.with_name(f'damaged-{at}-{offset}.zip')
                    try:
                        with self.assertRaisesRegex(ValueError, 'unproven redo custody'):
                            export_volume(self.path, output)
                        self.assertFalse(output.exists())
                        self.assertEqual(self.path.stat().st_mtime_ns, before.st_mtime_ns)
                        self.assertEqual(self.read(at), suspect)
                    finally:
                        self.write(at, bytes(BLOCK))
                        output.unlink(missing_ok=True)

    def test_g1_export_accepts_verified_opaque_redo_continuation(self):
        from v020_g1_export_v2 import export_volume

        # Old valid REDO occupies two blocks. Its tail is payload, not a
        # record header, even when the aligned block is nonzero.
        self.checkpointed_history()
        image = bytearray(BLOCK)
        image[-64:] = b'P' * 64
        record = self.record(2, 2, image, 4102, 0, 1)
        self.write(4095, record)
        output = self.path.with_name('opaque-continuation.zip')
        self.assertEqual(export_volume(self.path, output)['status'], 'EXPORTED')
        self.assertEqual(self.read(4096), record[BLOCK:])

    def test_g1_export_retains_crc_valid_current_commit_custody(self):
        from v020_g1_export_v2 import export_volume

        output = self.path.with_name('ambiguous-current-commit.zip')
        image = self.read(4102)
        self.transaction(2, 1, 1, [(4102, image)])
        good_commit = self.read(5)
        for field, value in ((0, 2), (28, 1)):
            with self.subTest(field=field):
                output.unlink(missing_ok=True)
                payload = bytearray(good_commit[64:128])
                struct.pack_into('<Q' if field == 0 else '<I', payload, field, value)
                bad = self.record(3, 3, payload, txid=1)
                self.write(5, bad)
                before = self.path.stat().st_mtime_ns
                with self.assertRaisesRegex(ValueError, 'unproven current-epoch COMMIT custody'):
                    export_volume(self.path, output)
                self.assertFalse(output.exists())
                self.assertEqual(self.read(5), bad)
                self.assertEqual(self.path.stat().st_mtime_ns, before)
        output.unlink(missing_ok=True)
        self.write(5, good_commit)
        self.assertEqual(export_volume(self.path, output)['status'], 'EXPORTED')
        output.unlink()
        self.write(5, bytes(BLOCK))
        self.assertEqual(export_volume(self.path, output)['status'], 'EXPORTED')

    def test_g1_export_requires_each_current_commit_at_consumed_position(self):
        from v020_g1_export_v2 import export_volume

        output = self.path.with_name('duplicate-current-commit.zip')
        image = self.read(4102)
        self.transaction(2, 1, 1, [(4102, image)])
        commit = self.read(5)
        # Exact duplicate, same LSN with different transaction identity,
        # and a second complete (but conflicting) transaction chain.
        for case in ('duplicate', 'different-txid', 'fork'):
            with self.subTest(case=case):
                if case == 'duplicate':
                    self.write(9, commit)
                elif case == 'different-txid':
                    payload = bytearray(commit[64:128])
                    struct.pack_into('<Q', payload, 0, 2)
                    self.write(9, self.record(3, 3, payload, txid=2))
                else:
                    other = bytearray(image)
                    other[-1] ^= 1
                    self.transaction(6, 1, 2, [(4102, other)])
                before = self.path.stat().st_mtime_ns
                blocks = [self.read(i) for i in range(2, 10)]
                try:
                    with self.assertRaisesRegex(ValueError, 'unproven current-epoch COMMIT custody'):
                        export_volume(self.path, output)
                    self.assertFalse(output.exists())
                    self.assertEqual(self.path.stat().st_mtime_ns, before)
                    self.assertEqual([self.read(i) for i in range(2, 10)], blocks)
                finally:
                    output.unlink(missing_ok=True)
                    self.write(6, bytes(4 * BLOCK))
        # Two distinct serial commits are not duplicates.
        self.transaction(6, 4, 2, [(4102, image)])
        self.assertEqual(export_volume(self.path, output)['status'], 'EXPORTED')
        output.unlink()
        # A verified prior-epoch residue is not current commit custody.
        self.checkpointed_history()
        self.assertEqual(export_volume(self.path, output)['status'], 'EXPORTED')

    def test_g1_export_rejects_unowned_tail_and_conflicting_continuation(self):
        from v020_g1_export_v2 import export_volume

        self.checkpointed_history()
        output = self.path.with_name('ambiguous-continuation.zip')
        # An aligned orphan cannot be dismissed as an opaque REDO tail.
        orphan = b'P' * 64 + bytes(BLOCK - 64)
        self.write(4097, orphan)
        with self.assertRaisesRegex(ValueError, 'unproven redo custody'):
            export_volume(self.path, output)
        self.assertFalse(output.exists())
        self.assertEqual(self.read(4097), orphan)
        self.write(4097, bytes(BLOCK))
        # A fully CRC-valid outer record still cannot hide a recognizable
        # newer header at the start of its aligned continuation.
        newer = self.record(1, 5, struct.pack('<IIQ', 1, 0, BLOCK))
        struct.pack_into('<Q', newer, 32, 3)
        newer[56:60] = bytes(4)
        struct.pack_into('<I', newer, 56, crc32c(newer[:64]))
        image = bytes(BLOCK - 64) + newer[:64]
        enclosing = self.record(2, 2, image, 4102, 0, 1)
        self.write(4095, enclosing)
        with self.assertRaisesRegex(ValueError, 'ambiguous newer log epoch'):
            export_volume(self.path, output)
        self.assertFalse(output.exists())
        self.assertEqual(self.read(4096), enclosing[BLOCK:])

    @unittest.skipUnless(shutil.which('openssl'), 'OpenSSL required for signed authority vectors')
    def test_g1_export_authenticates_old_state_and_each_active_acl_view(self):
        from test_v020_signed_scratch_vector import sign_scratch_fixture, signed_vector
        from v020_g1_export_v2 import export_volume
        from v020_g1_migration_authority import verify_archive
        from v020_g1_rebuild_v2 import rebuild

        self.capture()
        boot = bytearray(self.read(4241))
        struct.pack_into('<Q', boot, 24, 6)
        struct.pack_into('<I', boot, 32, crc32c(boot[:32]))
        self.write(4241, boot)
        system_inodes = bytearray(self.read(4116))
        system_inodes[256:512] = node(225, 1, 64, 224, 4241, sequence=6)
        self.write(4116, system_inodes)
        root = self.path.parent
        sidecar = root / 'authority'
        sidecar.mkdir()
        anchor = root / 'trusted-old-key.bin'
        anchor.write_bytes(bytes.fromhex('d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a'))
        config = signed_vector(sidecar, uuid=UUID)
        (sidecar / 'offline-config.bin').write_bytes(config)
        security = bytearray(BLOCK)
        struct.pack_into('<IHH16s6Q8xQ32s16Q', security, 0, 0x43595353, 2, 248, UUID,
                         7, 1, 1, 1, 2, 6, 1, hashlib.sha256(config).digest(), *([2] * 16))
        (sidecar / 'security-state.bin').write_bytes(seal(security, 72))
        rows = bytearray()
        for view in (0, 7):
            for index, rights in ((0, 1 << 14), (1, 1 << 8)):
                acl = bytearray(64)
                struct.pack_into('<II3QIIQI', acl, 0, index, 1, 1, 1, 1, rights, 0, 4, 0)
                rows.extend(struct.pack('<II', view, 0) + seal(acl, 60))
        acl_file = sidecar / 'file-acl-views.bin'
        acl_file.write_bytes(rows)

        original = root / 'plain.zip'
        export_volume(self.path, original)
        with zipfile.ZipFile(original) as archive:
            manifest = archive.read('manifest.json')
        message = root / 'authority-message.bin'
        options = {'authority_dir': sidecar, 'trusted_old_key': anchor}
        export_volume(self.path, message, prepare_authority_message=True, **options)
        expected = (b'CYX/G1-MIGRATION/LEGACY-AUTHORITY/v1' + hashlib.sha256(manifest).digest()
                    + hashlib.sha256(config).digest() + hashlib.sha256(security).digest()
                    + hashlib.sha256(rows).digest())
        self.assertEqual(message.read_bytes(), expected)
        signature = sign_scratch_fixture(sidecar, expected)
        (sidecar / 'legacy-authority.sig').write_bytes(signature)
        output = root / 'verified.zip'
        report = export_volume(self.path, output, **options)
        self.assertEqual(report['source_authority']['acl_rows'], 4)
        self.assertEqual(verify_archive(output, anchor)['status'], 'VERIFIED_SOURCE_AUTHORITY')
        target = root / 'invalid-target.raw'
        with self.assertRaisesRegex(ValueError, 'nonzero legacy BootEpoch'):
            rebuild(output, anchor, target)
        self.assertFalse(target.exists())
        with zipfile.ZipFile(output) as archive:
            self.assertEqual(archive.read('manifest.json'), manifest)
            self.assertEqual(archive.read('authority/legacy-authority.sig'), signature)
            self.assertEqual(archive.read('authority/security-state.bin'), security)
            changed_payload = root / 'modified-archive.zip'
            name = f"objects/{hashlib.sha256(b'A' * BLOCK).hexdigest()}"
            with zipfile.ZipFile(changed_payload, 'x') as modified:
                for item in archive.namelist():
                    modified.writestr(item, b'Z' * BLOCK if item == name else archive.read(item))
        with self.assertRaisesRegex(ValueError, 'contents differ from signed manifest'):
            verify_archive(changed_payload, anchor)

        missing = root / 'missing-authority.zip'
        stale_security = bytearray(security)
        struct.pack_into('<Q', stale_security, 64, 5)
        (sidecar / 'security-state.bin').write_bytes(seal(stale_security, 72))
        with self.assertRaisesRegex(ValueError, 'committed BootEpoch'):
            export_volume(self.path, missing, **options)
        self.assertFalse(missing.exists())
        (sidecar / 'security-state.bin').write_bytes(security)
        acl_file.write_bytes(rows[:-72])
        with self.assertRaisesRegex(ValueError, 'complete ACL coverage'):
            export_volume(self.path, missing, **options)
        self.assertFalse(missing.exists())

        altered = bytearray(rows[80:144])
        struct.pack_into('<I', altered, 32, 1 << 9)
        rows[80:144] = seal(altered, 60)
        acl_file.write_bytes(rows)
        with self.assertRaisesRegex(ValueError, 'signature verification failed'):
            export_volume(self.path, missing, **options)
        self.assertFalse(missing.exists())

    def signed_rebuild_source(self, views, *, evidence=None):
        from test_v020_signed_scratch_vector import sign_scratch_fixture, signed_vector
        from v020_g1_export_v2 import export_volume

        root = self.path.parent if evidence is None else evidence
        anchor = root / 'trusted-old-key.bin'
        anchor.write_bytes(bytes.fromhex('d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a'))
        config = signed_vector(root, uuid=UUID)
        (root / 'offline-config.bin').write_bytes(config)
        state = bytearray(BLOCK)
        epoch, = struct.unpack_from('<Q', self.read(4241), 24)
        struct.pack_into('<IHH16s6Q8xQ32s16Q', state, 0, 0x43595353, 2, 248, UUID,
                         epoch + 1, 1, 1, 1, 0, epoch, 1, hashlib.sha256(config).digest(), *([1] * 16))
        (root / 'security-state.bin').write_bytes(seal(state, 72))
        acls = []
        for inode, rights in ((0, 1 << 14), (1, 1 << 8)):
            row = bytearray(64)
            struct.pack_into('<II3QIIQI', row, 0, inode, 1, 1, 1, 1, rights, 0, 4, 0)
            acls.append(bytes(seal(row, 60)))
        (root / 'file-acl-views.bin').write_bytes(b''.join(
            struct.pack('<II', view, 0) + acl for view in views for acl in acls))
        options = {'authority_dir': root, 'trusted_old_key': anchor}
        archive, message = (root / name for name in ('signed.zip', 'message.bin'))
        export_volume(self.path, message, prepare_authority_message=True, **options)
        (root / 'legacy-authority.sig').write_bytes(sign_scratch_fixture(root, message.read_bytes()))
        export_volume(self.path, archive, **options)
        return archive, anchor, acls, state

    @unittest.skipUnless(shutil.which('openssl'), 'OpenSSL required for signed authority vectors')
    def test_g1_rebuild_preserves_nonempty_tree_and_signed_identity(self):
        from v020_g1_genesis import ACL, ROOT, SECURITY, SNAPSHOT_HEADS
        from v020_g1_rebuild_v2 import rebuild
        from v020_g1_snapshot_wire import read_header

        requests = bytearray(self.read(8338))
        watermark = bytearray(requests[512:640])
        struct.pack_into('<QQ', watermark, 16, 3, 19)
        requests[512:640] = seal(watermark, 124)
        self.write(8338, seal(requests, 508))

        archive, anchor, acls, state = self.signed_rebuild_source((0,))
        target = self.path.with_name('rebuilt.raw')

        report = rebuild(archive, anchor, target)
        self.assertEqual(report['status'], 'VERIFIED_TARGET_CANDIDATE')
        self.assertEqual(report['source_authority']['acl_rows'], 2)
        self.assertFalse(report['business_writes_open'])
        self.assertEqual(target.stat().st_size, 512 * 1024 * 1024)
        with target.open('rb') as image:
            first, second = image.read(BLOCK), image.read(BLOCK)
            self.assertEqual(first, second)
            self.assertEqual(first[16:32], UUID)
            self.assertEqual(struct.unpack_from('<3Q', first, 32), (1, 0, 1))
            for block, expected in ((ROOT + 1, b'A' * BLOCK), (ACL, b''.join(acls)), (SECURITY, state)):
                image.seek(block * BLOCK)
                self.assertEqual(image.read(len(expected)), expected)
            image.seek(SNAPSHOT_HEADS['request'] * BLOCK)
            self.assertEqual(read_header(image.read(BLOCK))[2][0], (3, 19))
        self.assertEqual(self.read(BUSINESS + 1), b'A' * BLOCK)
        with self.assertRaisesRegex(ValueError, 'target already exists'):
            rebuild(archive, anchor, target)

    def checkpointed_history(self, slot=0):
        old_bytes, indirect_block, indirect = self.install_indirect_extent()
        self.capture(slot=slot)
        replacement = BUSINESS + 41
        self.allocate(replacement)
        self.write(replacement, b'Z' * BLOCK)
        table = bytearray(self.read(4102))
        live_inode = table[256:512]
        struct.pack_into('<Q', live_inode, 24, 2)
        struct.pack_into('<I', live_inode, 52, replacement)
        table[256:512] = seal(live_inode, 252)
        self.write(4102, table)
        boot = bytearray(self.read(4241))
        struct.pack_into('<Q', boot, 24, 1)
        struct.pack_into('<I', boot, 32, crc32c(boot[:32]))
        self.write(4241, boot)
        system = bytearray(self.read(4116))
        system[256:512] = node(225, 1, 64, 224, 4241, sequence=1)
        self.write(4116, system)
        checkpoint = bytearray(self.read(1))
        struct.pack_into('<3Q', checkpoint, 32, 2, 4, 2)
        self.write(1, seal(checkpoint, 108))
        return old_bytes, indirect_block, indirect

    def completed_age(self, control_generation, age_generation, age_seconds):
        control = bytearray(self.read(4118))
        struct.pack_into('<Q', control, 24, control_generation)
        struct.pack_into('<2Q', control, 48, age_seconds * 10**9, age_generation)
        self.write(4118, seal(control, 240))
        checkpoint = bytearray(self.read(1))
        struct.pack_into('<Q', checkpoint, 40, 4 + 3 * age_generation)
        self.write(1, seal(checkpoint, 108))

    @unittest.skipUnless(shutil.which('openssl'), 'OpenSSL required for signed authority vectors')
    def test_g1_rebuild_on_demand_retention_floor(self):
        from v020_g1_genesis import SNAPSHOT_HEADS
        from v020_g1_rebuild_v2 import rebuild
        from v020_g1_migration_authority import verify_archive

        slot = 6
        self.checkpointed_history(slot=slot)
        for seconds in (1, 3599, 3600, 3601):
            with self.subTest(seconds=seconds):
                catalog = bytearray(self.read(4119))
                deadline = seconds * 10**9
                struct.pack_into('<Q', catalog, 512 + slot * 448 + 48, deadline)
                self.write(4119, seal(catalog, 40))
                evidence = self.path.parent / f'retention-{seconds}'
                evidence.mkdir()
                archive, anchor, _, _ = self.signed_rebuild_source((0, slot + 1), evidence=evidence)
                verify_archive(archive, anchor)
                target = evidence / 'target.raw'
                if seconds < 3600:
                    with self.assertRaisesRegex(ValueError, 'legacy on-demand retention below historical minimum'):
                        rebuild(archive, anchor, target)
                    self.assertFalse(target.exists())
                else:
                    report = rebuild(archive, anchor, target)
                    self.assertFalse(report['business_writes_open'])
                    with target.open('rb') as image:
                        image.seek(SNAPSHOT_HEADS['protection'] * BLOCK + 72 + slot * 8)
                        self.assertEqual(struct.unpack('<Q', image.read(8)), (deadline,))

    def check_periodic_retention_floor(self, slot, hours):
        from v020_g1_genesis import SNAPSHOT_HEADS
        from v020_g1_rebuild_v2 import rebuild
        from v020_g1_migration_authority import verify_archive

        self.checkpointed_history(slot=slot)
        floor = hours * 3600 * 10**9
        for delta in (-1, 0, 1):
            with self.subTest(slot=slot, delta=delta):
                catalog = bytearray(self.read(4119))
                deadline = floor + delta
                struct.pack_into('<Q', catalog, 512 + slot * 448 + 48, deadline)
                self.write(4119, seal(catalog, 40))
                evidence = self.path.parent / f'periodic-{slot}-{delta}'
                evidence.mkdir()
                archive, anchor, _, _ = self.signed_rebuild_source((0, slot + 1), evidence=evidence)
                verify_archive(archive, anchor)
                target = evidence / 'target.raw'
                if delta < 0:
                    with self.assertRaisesRegex(ValueError, 'legacy periodic retention below historical minimum'):
                        rebuild(archive, anchor, target)
                    self.assertFalse(target.exists())
                else:
                    report = rebuild(archive, anchor, target)
                    self.assertFalse(report['business_writes_open'])
                    with target.open('rb') as image:
                        image.seek(SNAPSHOT_HEADS['protection'] * BLOCK + 72 + slot * 8)
                        self.assertEqual(struct.unpack('<Q', image.read(8)), (deadline,))

    @unittest.skipUnless(shutil.which('openssl'), 'OpenSSL required for signed authority vectors')
    def test_g1_rebuild_short_periodic_retention_floor(self):
        self.check_periodic_retention_floor(2, 18)

    @unittest.skipUnless(shutil.which('openssl'), 'OpenSSL required for signed authority vectors')
    def test_g1_rebuild_long_periodic_retention_floor(self):
        self.check_periodic_retention_floor(3, 144)

    @unittest.skipUnless(shutil.which('openssl'), 'OpenSSL required for signed authority vectors')
    def test_g1_rebuild_retains_an_active_history_and_indirect_extent_bytes(self):
        from v020_g1_genesis import BOOT, SNAPSHOT_HEADS
        from v020_g1_rebuild_v2 import rebuild
        from v020_snapshot_catalog_vectors import decode

        old_bytes, indirect_block, indirect = self.checkpointed_history()
        archive, anchor, _, _ = self.signed_rebuild_source((0, 1))
        with zipfile.ZipFile(archive) as backup:
            self.assertEqual(backup.read(f'legacy/extents/{indirect_block}.bin'), indirect)
        target = self.path.with_name('rebuilt-history.raw')
        report = rebuild(archive, anchor, target)
        self.assertEqual(report['retained_snapshots'], 1)
        self.assertEqual(report['boot_epoch'], 1)
        with target.open('rb') as image:
            def page(home):
                image.seek(home * BLOCK)
                return image.read(BLOCK)

            catalog_home = SNAPSHOT_HEADS['catalog']
            self.assertEqual(struct.unpack_from('<3Q', page(0), 32), (1, 0, 1))
            self.assertEqual(struct.unpack_from('<3Q', page(1), 32), (2, 4, 2))
            self.assertEqual(struct.unpack_from('<Q', page(BOOT), 24), (1,))
            capture = decode(catalog_home, page(catalog_home)).entries[0].capture
            self.assertEqual((capture.snapshot_id, capture.generation, capture.capture_lsn), (1, 1, 0))
            self.assertEqual(struct.unpack_from('<Q', page(SNAPSHOT_HEADS['protection']), 72), (18 * 3600 * 10**9,))
            for inode_table, expected in ((4102, b'Z' * BLOCK + old_bytes[BLOCK:]),
                                         (capture.block() + 1, old_bytes)):
                logical, physical, count = struct.unpack_from('<III', page(inode_table), 256 + 48)
                self.assertEqual((logical, count), (0, 17))
                image.seek(physical * BLOCK)
                self.assertEqual(image.read(len(expected)), expected)

    @unittest.skipUnless(shutil.which('openssl'), 'OpenSSL required for signed authority vectors')
    def test_g1_rebuild_preserves_completed_online_age_and_remaining_retention(self):
        from v020_g1_genesis import SNAPSHOT_HEADS
        from v020_g1_rebuild_v2 import rebuild

        self.checkpointed_history()
        self.completed_age(4, 2, 180)
        archive, anchor, _, _ = self.signed_rebuild_source((0, 1))
        target = self.path.with_name('rebuilt-aged-history.raw')
        original_control = self.read(4118)

        self.assertEqual(rebuild(archive, anchor, target)['boot_epoch'], 1)
        with target.open('rb') as image:
            image.seek(BLOCK + 32)
            self.assertEqual(struct.unpack('<3Q', image.read(24)), (2, 10, 2))
            image.seek(SNAPSHOT_HEADS['protection'] * BLOCK)
            protection = image.read(BLOCK)
        self.assertEqual(protection, seal(bytearray(protection), 32))
        self.assertEqual(struct.unpack_from('<Q', protection, 24), (4,))
        generation, view, age, deadline = struct.unpack_from('<4Q', protection, 48)
        self.assertEqual((generation, view, age, deadline), (1, 1, 180 * 10**9, 18 * 3600 * 10**9))
        self.assertEqual(deadline - age, (18 * 3600 - 180) * 10**9)
        self.assertEqual(protection[136], 0)
        self.assertEqual(self.read(4118), original_control)

    @unittest.skipUnless(shutil.which('openssl'), 'OpenSSL required for signed authority vectors')
    def test_g1_rebuild_refuses_unproven_online_age(self):
        from v020_g1_rebuild_v2 import rebuild

        self.checkpointed_history()
        target = self.path.with_name('refused-age.raw')
        for control_generation, age_generation, age_seconds in ((2, 2, 180), (4, 2, 119), (4, 0, 180)):
            with self.subTest(control=control_generation, age=age_generation, seconds=age_seconds):
                self.completed_age(control_generation, age_generation, age_seconds)
                with tempfile.TemporaryDirectory() as scratch:
                    archive, anchor, _, _ = self.signed_rebuild_source((0, 1), evidence=Path(scratch))
                    with self.assertRaisesRegex(ValueError, 'legacy online age counters'):
                        rebuild(archive, anchor, target)
                    self.assertFalse(target.exists())

    def test_snapshot_digest_and_required_old_allocation_fail_closed(self):
        self.capture()
        old = self.read(4211); corrupt = bytearray(old); corrupt[300] ^= 1; self.write(4211, corrupt)
        with self.assertRaisesRegex(ValueError, 'inode image digest'): inspect(self.path)
        self.write(4211, old)
        table = bytearray(self.read(4102)); table[256:512] = node(1, 1, 0, 0); self.write(4102, table)
        bitmap = bytearray(self.read(4098)); block = BUSINESS + 1; bitmap[block // 8] &= ~(1 << (block % 8)); self.write(4098, bitmap)
        with self.assertRaisesRegex(ValueError, 'allocation'): inspect(self.path)

    def test_metadata_prefix_publishes_cow_bytes_and_discards_incomplete_tail(self):
        table = bytearray(self.read(4102)); table[256:512] = node(1, 1, BLOCK, 0, BUSINESS + 2, sequence=2)
        bitmap = bytearray(self.read(4098)); bitmap[(BUSINESS + 2) // 8] |= 1 << ((BUSINESS + 2) % 8)
        self.write(BUSINESS + 2, b'B' * BLOCK)
        self.transaction(2, 1, 1, [(4102, table), (4098, bitmap)])
        later = bytearray(table); later[256:512] = node(1, 1, BLOCK, 0, BUSINESS + 3, sequence=3)
        self.transaction(8, 5, 2, [(4102, later)], commit=False)
        result = inspect(self.path)
        self.assertEqual((result['last_commit_lsn'], result['committed_transactions'], result['replayed_blocks']), (4, 1, 2))
        self.assertTrue(result['discarded_tail'])
        self.assertEqual(result['files']['/value']['durable_write_seq'], 2)
        self.assertEqual(result['files']['/value']['sha256'], hashlib.sha256(b'B' * BLOCK).hexdigest())

    def test_business_redo_cannot_overwrite_live_or_historical_blocks(self):
        self.capture()
        self.transaction(2, 1, 1, [(BUSINESS + 1, b'B' * BLOCK)])
        with self.assertRaisesRegex(ValueError, 'REDO.*COMMIT'): inspect(self.path)
        self.assertEqual(self.read(BUSINESS + 1), b'A' * BLOCK)

    def test_cross_namespace_extent_and_directory_references_are_rejected(self):
        table = bytearray(self.read(4102)); original = bytes(table)
        table[256:512] = node(1, 1, BLOCK, 0, 4242); self.write(4102, table)
        with self.assertRaisesRegex(ValueError, 'namespace'): inspect(self.path)
        self.write(4102, original)
        self.write(BUSINESS, directory_entry(225, 'boot') + bytes(BLOCK - 128))
        with self.assertRaisesRegex(ValueError, 'namespace'): inspect(self.path)

    def test_legacy_or_conflicting_superblocks_are_not_v2_mounts(self):
        sb = bytearray(self.read(0)); original = bytes(sb)
        struct.pack_into('<H', sb, 4, 1); seal(sb, 108); self.write(0, sb); self.write(1, sb)
        with self.assertRaisesRegex(ValueError, 'superblock'): inspect(self.path)
        self.write(0, original); sb = bytearray(original); struct.pack_into('<Q', sb, 40, 1)
        self.write(1, seal(sb, 108))
        with self.assertRaisesRegex(ValueError, 'disagreement'): inspect(self.path)

    def test_catalog_width_and_request_header_reserved_fields_are_checked(self):
        catalog = bytearray(self.read(4119)); original = bytes(catalog)
        struct.pack_into('<II', catalog, 8, 448, 8); self.write(4119, seal(catalog, 40))
        with self.assertRaisesRegex(ValueError, 'catalog'): inspect(self.path)
        self.write(4119, original)
        requests = bytearray(self.read(8338)); requests[48] = 1; self.write(8338, seal(requests, 508))
        with self.assertRaisesRegex(ValueError, 'request object'): inspect(self.path)

    def install_indirect_extent(self):
        table = bytearray(self.read(4102))
        child = node(1, 1, 17 * BLOCK, 0, BUSINESS + 1, sequence=1)
        struct.pack_into('<H', child, 32, 16)
        child[48:240] = bytes(192)
        expected = bytearray()
        for index in range(17):
            block = BUSINESS + 1 + index * 2
            self.allocate(block); payload = bytes([index + 1]) * BLOCK
            self.write(block, payload); expected.extend(payload)
            if index < 16:
                struct.pack_into('<III', child, 48 + index * 12, index, block, 1)
        indirect_block = BUSINESS + 40
        self.allocate(indirect_block)
        struct.pack_into('<IH', child, 240, indirect_block, 1)
        table[256:512] = seal(child, 252); self.write(4102, table)
        indirect = bytearray(BLOCK)
        struct.pack_into('<IHHIH', indirect, 0, 0x43594558, 2, 32, 1, 1)
        struct.pack_into('<Q', indirect, 16, 1)
        struct.pack_into('<III', indirect, 32, 16, BUSINESS + 33, 1)
        self.write(indirect_block, seal(indirect, 4092))
        return bytes(expected), indirect_block, indirect

    def test_indirect_extent_identity_and_complete_mapping_are_verified(self):
        expected, indirect_block, indirect = self.install_indirect_extent()
        result = inspect(self.path)
        self.assertEqual(result['files']['/value']['sha256'], hashlib.sha256(expected).hexdigest())
        self.assertEqual(result['files']['/value']['ext_count'], 1)
        struct.pack_into('<Q', indirect, 16, 2); self.write(indirect_block, seal(indirect, 4092))
        with self.assertRaisesRegex(ValueError, 'indirect extent identity'): inspect(self.path)
        struct.pack_into('<Q', indirect, 16, 1)
        struct.pack_into('<I', indirect, 36, indirect_block); self.write(indirect_block, seal(indirect, 4092))
        with self.assertRaisesRegex(ValueError, 'ownership'): inspect(self.path)

    def test_deleting_identity_survives_durable_gc_without_reopening_old_data(self):
        self.capture()
        table = bytearray(self.read(4102)); table[256:512] = node(1, 1, parent=0)
        self.write(4102, table)
        bitmap = bytearray(self.read(4098)); block = BUSINESS + 1
        bitmap[block // 8] &= ~(1 << (block % 8)); self.write(4098, bitmap)
        catalog = bytearray(self.read(4119)); at = 512 + 6 * 448
        struct.pack_into('<I', catalog, at, 2); struct.pack_into('<Q', catalog, at + 136, 1)
        self.write(4119, seal(catalog, 40))
        ctl = bytearray(self.read(4118)); struct.pack_into('<QQI', ctl, 104, 1, 1, 2)
        self.write(4118, seal(ctl, 240))
        sb = bytearray(self.read(0)); struct.pack_into('<3Q', sb, 32, 2, 1, 2)
        self.write(0, seal(sb, 108)); self.write(1, sb)
        result = inspect(self.path)
        self.assertEqual(result['control']['gc_phase'], 2)
        self.assertEqual(result['snapshots'][0]['state'], 2)
        self.assertEqual(result['snapshots'][0]['files'], {})

    def test_directory_bytes_beyond_published_size_must_be_zero(self):
        page = bytearray(self.read(BUSINESS)); page[256] = 1; self.write(BUSINESS, page)
        with self.assertRaisesRegex(ValueError, 'beyond inode size'): inspect(self.path)


if __name__ == '__main__':
    unittest.main()
