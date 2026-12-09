"""Execute the exact local-patch helper on Linux, including syscall failures.

These are HOST_LINUX_REFERENCE checks; native guest admission/reclamation and
the fixed Bash workflows remain separate acceptance gates.
"""
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from tools import build_bash as build


HARNESS = r'''
#define _GNU_SOURCE 1
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

enum failure { NONE, CREATE, RESIZE, WRITE, ZERO, SEEK, SEAL, SETFD };
static enum failure failure;
static int created = -1, creates, closes, writes, partial;
static int test_create(const char *name, unsigned flags) {
  creates++;
  if (failure == CREATE) { errno = EMFILE; return -1; }
  created = memfd_create(name, flags);
  return created;
}
static int test_resize(int fd, off_t length) {
  if (failure == RESIZE) { errno = ENOMEM; return -1; }
  return ftruncate(fd, length);
}
static ssize_t test_write(int fd, const void *bytes, size_t count) {
  writes++;
  if (failure == WRITE) { errno = EIO; return -1; }
  if (failure == ZERO) return 0;
  if (partial && writes == 1) { errno = EINTR; return -1; }
  if (partial && count > 13) count = 13;
  return write(fd, bytes, count);
}
static off_t test_seek(int fd, off_t offset, int whence) {
  if (failure == SEEK) { errno = ESPIPE; return -1; }
  return lseek(fd, offset, whence);
}
static int test_fcntl(int fd, int command, int argument) {
  if (failure == SEAL && command == F_ADD_SEALS) { errno = EBUSY; return -1; }
  if (failure == SETFD && command == F_SETFD) { errno = EBADF; return -1; }
  return fcntl(fd, command, argument);
}
static int test_close(int fd) {
  int result = close(fd);
  closes++;
  errno = ERANGE; /* Closing must not erase the original failure. */
  return result;
}
#define memfd_create test_create
#define ftruncate test_resize
#define write test_write
#define lseek test_seek
#define fcntl test_fcntl
#define close test_close
@EXACT_HELPER@
#undef memfd_create
#undef ftruncate
#undef write
#undef lseek
#undef fcntl
#undef close

#define CHECK(condition) do { if (!(condition)) { \
  fprintf(stderr, "line %d failed: %s (errno %d)\n", __LINE__, #condition, errno); \
  return 1; } } while (0)

int main(void) {
  const int expected[] = { 0, EMFILE, ENOMEM, EIO, ENOSPC, ESPIPE, EBUSY, EBADF };
  const size_t length = 128 * 1024;
  char *bytes = malloc(length), *readback = malloc(length);
  CHECK(bytes && readback);
  for (size_t i = 0; i < length; i++) bytes[i] = (char)('a' + i % 26);
  for (failure = CREATE; failure <= SETFD; failure++) {
    creates = closes = writes = 0; created = -1;
    CHECK(cyxia_heredoc_to_memfd(bytes, length) == -1);
    CHECK(errno == expected[failure]);
    CHECK(creates == 1 && closes == (failure == CREATE ? 0 : 1));
    if (created >= 0) CHECK(fcntl(created, F_GETFD) == -1 && errno == EBADF);
  }
  failure = NONE; creates = closes = 0;
  CHECK(cyxia_heredoc_to_memfd(bytes, 8 * 1024 * 1024 + 1) == -1);
  CHECK(errno == EFBIG && creates == 0 && closes == 0);

  /* Force the same descriptor==redirector branch that skips Bash's dup2. */
  close(0);
  partial = 1; writes = 0;
  int fd = cyxia_heredoc_to_memfd(bytes, length);
  CHECK(fd == 0 && writes > 2);
  CHECK(fcntl(fd, F_GETFD) == 0);
  CHECK(fcntl(fd, F_GET_SEALS) == (F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL));
  size_t total = 0;
  while (total < length) {
    ssize_t n = read(fd, readback + total, length - total);
    CHECK(n > 0);
    total += (size_t)n;
  }
  CHECK(memcmp(bytes, readback, length) == 0);
  CHECK(read(fd, readback, 1) == 0);
  CHECK(write(fd, "x", 1) == -1 && errno == EPERM);
  CHECK(ftruncate(fd, 0) == -1 && errno == EPERM);
  CHECK(ftruncate(fd, (off_t)length + 1) == -1 && errno == EPERM);
  CHECK(close(fd) == 0);
  free(readback); free(bytes);
  puts("HOST_LINUX_REFERENCE: 7 fault stages; limit; short write/EINTR; seals; fd0/CLOEXEC PASS");
  return 0;
}
'''


class MemfdHeredocPatchTests(unittest.TestCase):
    @unittest.skipUnless(sys.platform.startswith('linux') and shutil.which('cc'),
                         'this reference harness requires Linux and a host C compiler')
    def test_actual_patch_helper_cleanup_sealing_and_complete_content(self):
        local = build.load_local_patches()
        path = build.ROOT / local['patches'][0]['path']
        # Compile the implementation added by the patch, not a second copy of
        # its algorithm. The full upstream application is checked by prepare.
        added = '\n'.join(line[1:] for line in path.read_text().splitlines()
                          if line.startswith('+') and not line.startswith('+++')) + '\n'
        start = added.index('static int\ncyxia_heredoc_to_memfd (')
        end = added.index('\n}\n', start) + 3
        helper = added[start:end]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source, binary = root / 'harness.c', root / 'harness'
            source.write_text(HARNESS.replace('@EXACT_HELPER@', helper))
            env = build.build_environment()
            compiled = subprocess.run([shutil.which('cc'), '-std=c11', '-O2', '-Wall',
                                       '-Wextra', '-Werror', str(source), '-o', str(binary)],
                                      env=env, text=True, capture_output=True, timeout=30)
            self.assertEqual(compiled.returncode, 0, compiled.stdout + compiled.stderr)
            result = subprocess.run([str(binary)], env=env, text=True,
                                    capture_output=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn('HOST_LINUX_REFERENCE:', result.stdout)


if __name__ == '__main__':
    unittest.main()
