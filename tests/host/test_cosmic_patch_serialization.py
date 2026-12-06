"""Exercise the actual locked COSMIC patch files with Git, without upstream downloads.

The source fixtures are synthesized from exact hunk preimages, not upstream builds.
In particular, preserve a non-EOF suffix when the original patch has trailing
context; converting that context to delete/add can make git apply require EOF.
"""
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2] / 'ports/cosmic'
PATCHES = (
    'native-app-library-v1/activation.patch',
    'native-compositor-performance-v1/native.patch',
    'native-compositor-performance-v1/native-scanout.patch',
    'native-compositor-performance-v1/smithay-damage.patch',
    'native-panel-frame-damage-v1/native.patch',
    'native-panel-frame-damage-v1/shm/panel.patch',
    'native-shm-damage-v1/softbuffer.patch',
    'native-shm-damage-v1/presentation/native.patch',
    'native-shm-damage-v1/raster/raster.patch',
)
# The original pinned patches have no trailing context on these two EOF hunks.
EOF_FILES = {
    ('native-compositor-performance-v1/native.patch',
     'src/wayland/handlers/image_copy_capture/user_data.rs'),
    ('native-compositor-performance-v1/native.patch', 'Cargo.toml'),
}
HUNK = re.compile(rb'^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@[^\n]*\n$')


def parse_patch(data):
    """Parse only the reviewed, non-renaming text patch subset; fail on ambiguity."""
    lines = data.splitlines(keepends=True)
    files = {}
    i = 0
    while i < len(lines):
        if lines[i:] == [b'# End of patch\n']:
            break
        assert lines[i].startswith(b'--- a/'), (i, lines[i])
        name = lines[i][6:-1].decode('utf-8')
        assert name and all(p not in ('', '.', '..') for p in name.split('/'))
        assert lines[i + 1] == b'+++ b/' + name.encode() + b'\n'
        assert name not in files
        files[name] = hunks = []
        i += 2
        while i < len(lines) and lines[i].startswith(b'@@ '):
            m = HUNK.fullmatch(lines[i])
            assert m, lines[i]
            old_pos, old_n, new_pos, new_n = (int(x or b'1') for x in m.groups())
            old = []
            new = []
            i += 1
            while len(old) < old_n or len(new) < new_n:
                line = lines[i]
                i += 1
                if line == b'\n' or line.startswith(b' '):
                    value = line if line == b'\n' else line[1:]
                    old.append(value)
                    new.append(value)
                elif line.startswith(b'-'):
                    old.append(line[1:])
                elif line.startswith(b'+'):
                    new.append(line[1:])
                else:
                    raise AssertionError((name, line))
                assert len(old) <= old_n and len(new) <= new_n
            hunks.append((old_pos - bool(old_n), old, new_pos - bool(new_n), new))
        assert hunks
    assert files
    return files


def check_fixture(port, relative):
    patch = (port / relative).resolve()
    files = parse_patch(patch.read_bytes())
    expected = {}
    with tempfile.TemporaryDirectory(prefix='cosmic-patch-serialization-') as temporary:
        stage = Path(temporary)
        for name, hunks in files.items():
            pre = []
            post = []
            for old_pos, old, new_pos, new in hunks:
                assert old_pos >= len(pre), (name, old_pos, len(pre))
                gap = [f'CYXIA_FIXTURE_UNCHANGED_{i}\n'.encode()
                       for i in range(len(pre), old_pos)]
                pre.extend(gap)
                post.extend(gap)
                assert new_pos == len(post), (name, new_pos, len(post))
                pre.extend(old)
                post.extend(new)
            if (relative, name) not in EOF_FILES:
                pre.append(b'CYXIA_FIXTURE_NON_EOF_SUFFIX\n')
                post.append(b'CYXIA_FIXTURE_NON_EOF_SUFFIX\n')
            path = stage / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b''.join(pre))
            expected[path] = b''.join(post)
        for flags in (['--check'], []):
            result = subprocess.run(['git', 'apply', *flags, str(patch)], cwd=stage,
                                    capture_output=True, timeout=20)
            assert result.returncode == 0, (relative, flags, result.stderr.decode())
        for path, contents in expected.items():
            assert path.read_bytes() == contents, (relative, path.name)
    return sum(len(hunks) for hunks in files.values())


class CosmicPatchSerialization(unittest.TestCase):
    def test_locked_patch_hunk_fixtures(self):
        for relative in PATCHES:
            with self.subTest(patch=relative):
                self.assertGreater(check_fixture(ROOT, relative), 0)


if __name__ == '__main__':
    unittest.main()
