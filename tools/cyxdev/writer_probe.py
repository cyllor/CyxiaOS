"""CyxDev writer protocol probe: local fixture only, no production adapter.

SQLite is durable within the SAME persistent volume. It is not a shared
Actions queue. The fixture-review marker is not production authentication.
No token, network operation, remote push, or target PR merge is implemented.
"""
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import subprocess
import tempfile

DESIGN = "37599d65c8f9a9deb98c39bc001d4713a56d094d"
FIELDS = {"repository", "design_commit", "package_id", "request_id", "run_id",
          "target", "base", "commit", "tree", "patch_sha256", "evidence_sha256",
          "test_tree"}
REFS = {"development": "refs/heads/fixture-dev", "target-pr": "refs/heads/fixture-target"}


class Blocked(RuntimeError):
    """A negative or uncertain result: never infer successful publication."""


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def manifest_bytes(m, patch, evidence):
    if set(m) != FIELDS or any(type(v) is not str for v in m.values()):
        raise Blocked("manifest schema")
    if m["repository"] != "cyllor/CyxiaOS" or m["design_commit"] != DESIGN or m["target"] not in REFS:
        raise Blocked("repository/design/target allowlist")
    for k in ("package_id", "request_id", "run_id"):
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", m[k]):
            raise Blocked("identifier")
    for k in ("base", "commit", "tree", "test_tree"):
        if not re.fullmatch(r"[a-f0-9]{40}", m[k]) or m[k] == "0" * 40:
            raise Blocked("object identity")
    if m["base"] == m["commit"] or m["tree"] != m["test_tree"]:
        raise Blocked("test tree or commit identity")
    if not isinstance(patch, bytes) or not isinstance(evidence, bytes) or not patch or not evidence:
        raise Blocked("missing payload")
    if len(patch) > 8 * 1024 * 1024 or len(evidence) > 16 * 1024 * 1024:
        raise Blocked("fixture payload limit")
    if sha256(patch) != m["patch_sha256"] or sha256(evidence) != m["evidence_sha256"]:
        raise Blocked("payload digest")
    return json.dumps(m, sort_keys=True, separators=(",", ":"))


class LocalGit:
    """Only synthetic refs in a test-created local repository; never a remote."""
    def __init__(self, repo):
        self.repo = Path(repo).resolve()
        if not (self.repo / ".git").is_dir():
            raise Blocked("fixture repo required")
        if self.git("remote").strip():
            raise Blocked("remote-bearing repo is not a fixture")
        for ref in REFS.values():
            self.git("show-ref", "--verify", ref)

    def git(self, *args, data=None, index=None, checked=True):
        env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        # Object identity and ancestry must be those of the stored Git objects,
        # not the mutable replacement or legacy graft view of local history.
        env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL="/dev/null",
                   GIT_TERMINAL_PROMPT="0", GIT_NO_REPLACE_OBJECTS="1",
                   GIT_GRAFT_FILE="/dev/null")
        if index is not None:
            env["GIT_INDEX_FILE"] = str(index)
        p = subprocess.run(["git", "-C", str(self.repo), "-c", "core.hooksPath=/dev/null", *args],
                           input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           env=env, timeout=20)
        if not checked:
            return p
        if p.returncode:
            raise Blocked("git " + args[0] + " exit " + str(p.returncode))
        return p.stdout

    def head(self, target):
        if target not in REFS:
            raise Blocked("target")
        return self.git("rev-parse", "--verify", REFS[target]).strip().decode()

    def ancestor(self, old, new):
        p = self.git("merge-base", "--is-ancestor", old, new, checked=False)
        if p.returncode not in (0, 1):
            raise Blocked("unknown ancestry")
        return p.returncode == 0

    def verify(self, m, patch):
        commit, base, tree = m["commit"], m["base"], m["tree"]
        if self.git("cat-file", "-t", commit).strip() != b"commit":
            raise Blocked("not a commit")
        if self.git("rev-list", "--parents", "-n", "1", commit).decode().split() != [commit, base]:
            raise Blocked("parent mismatch; merge not supported by fixture")
        if self.git("rev-parse", commit + "^{tree}").strip().decode() != tree:
            raise Blocked("commit tree mismatch")
        # Reconstruct in an independent index; includes newly created files.
        with tempfile.TemporaryDirectory() as d:
            idx = Path(d) / "index"
            self.git("read-tree", base, index=idx)
            self.git("apply", "--cached", "--check", "-", data=patch, index=idx)
            self.git("apply", "--cached", "-", data=patch, index=idx)
            if self.git("write-tree", index=idx).strip().decode() != tree:
                raise Blocked("reconstructed tree mismatch")

    def cas(self, target, new, expected):
        if target != "development" or not self.ancestor(expected, new):
            raise Blocked("non-fast-forward or target PR required")
        # Git validates the old object ID while holding the ref transaction lock.
        self.git("update-ref", REFS[target], new, expected)


class Queue:
    def __init__(self, db):
        self.db = str(db)
        with self.tx() as c:
            c.execute("""CREATE TABLE IF NOT EXISTS requests(
                package TEXT PRIMARY KEY, request TEXT UNIQUE NOT NULL,
                manifest TEXT NOT NULL, patch BLOB NOT NULL, evidence BLOB NOT NULL,
                state TEXT NOT NULL CHECK(state IN
                  ('queued','validated','authorized','writing','committed','blocked','rejected')),
                owner TEXT, approval TEXT)""")
            c.execute("CREATE UNIQUE INDEX IF NOT EXISTS one_writer ON requests(state) WHERE state='writing'")
            c.execute("""CREATE TABLE IF NOT EXISTS journal(
                seq INTEGER PRIMARY KEY, package TEXT NOT NULL, state TEXT NOT NULL, detail TEXT NOT NULL)""")

    @contextmanager
    def tx(self):
        c = sqlite3.connect(self.db, timeout=10, isolation_level=None)
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA synchronous=FULL")
        try:
            c.execute("BEGIN IMMEDIATE")
            yield c
            c.commit()
        except BaseException:
            c.rollback()
            raise
        finally:
            c.close()

    @staticmethod
    def row(c, package):
        r = c.execute("SELECT * FROM requests WHERE package=?", (package,)).fetchone()
        if r is None:
            raise Blocked("unknown package")
        return r

    @staticmethod
    def record(c, package, state, detail):
        c.execute("INSERT INTO journal(package,state,detail) VALUES(?,?,?)", (package, state, detail))

    def state(self, package):
        with self.tx() as c:
            return self.row(c, package)["state"]

    def count(self):
        with self.tx() as c:
            return c.execute("SELECT count(*) FROM requests").fetchone()[0]

    def submit(self, m, patch, evidence):
        raw = manifest_bytes(m, patch, evidence)
        with self.tx() as c:
            r = c.execute("SELECT * FROM requests WHERE package=? OR request=?",
                          (m["package_id"], m["request_id"])).fetchall()
            if r:
                if len(r) == 1 and (r[0]["manifest"], r[0]["patch"], r[0]["evidence"]) == (raw, patch, evidence):
                    return r[0]["state"]
                raise Blocked("package/request collision")
            c.execute("INSERT INTO requests VALUES(?,?,?,?,?,'queued',NULL,NULL)",
                      (m["package_id"], m["request_id"], raw, patch, evidence))
            self.record(c, m["package_id"], "queued", "durable payload")
            return "queued"

    @staticmethod
    def payload(r):
        m = json.loads(r["manifest"])
        if manifest_bytes(m, r["patch"], r["evidence"]) != r["manifest"] or m["package_id"] != r["package"] or m["request_id"] != r["request"]:
            raise Blocked("stored identity mismatch")
        return m

    def validate(self, package, backend):
        failure = None
        with self.tx() as c:
            r = self.row(c, package)
            if r["state"] != "queued":
                raise Blocked("validation phase")
            try:
                m = self.payload(r)
                backend.verify(m, r["patch"])
            except Blocked as exc:
                failure = str(exc)
                c.execute("UPDATE requests SET state='rejected' WHERE package=?", (package,))
                self.record(c, package, "rejected", failure)
            else:
                c.execute("UPDATE requests SET state='validated' WHERE package=?", (package,))
                self.record(c, package, "validated", m["tree"])
        if failure is not None:
            raise Blocked(failure)

    def authorize(self, package, reviewed_tree, fixture_review):
        # Only the fixture harness invokes this. Not an authenticated production gate.
        with self.tx() as c:
            r = self.row(c, package)
            m = self.payload(r)
            if r["state"] != "validated" or reviewed_tree != m["tree"] or fixture_review != "fixture-review":
                raise Blocked("fixture authorization")
            c.execute("UPDATE requests SET state='authorized',approval=? WHERE package=?", (fixture_review, package))
            self.record(c, package, "authorized", reviewed_tree)

    def claim(self, package):
        with self.tx() as c:
            r = self.row(c, package)
            m = self.payload(r)
            if r["state"] != "authorized" or r["approval"] != "fixture-review" or m["target"] != "development":
                raise Blocked("not a locally authorized development request")
            if c.execute("SELECT 1 FROM requests WHERE state='writing'").fetchone():
                raise Blocked("writer already claimed; no expiry or theft")
            token = secrets.token_hex(32)
            c.execute("UPDATE requests SET state='writing',owner=? WHERE package=?", (token, package))
            self.record(c, package, "writing", m["commit"])
            return token

    def execute(self, package, token, backend):
        # Journal lock covers the local CAS; a process death rolls back the
        # journal only. The previously persisted writing state stays fenced.
        with self.tx() as c:
            r = self.row(c, package)
            if r["state"] != "writing" or r["owner"] != token or not token or r["approval"] != "fixture-review":
                raise Blocked("not the claiming fixture writer")
            m = self.payload(r)
            backend.verify(m, r["patch"])
            if backend.head(m["target"]) != m["base"]:
                raise Blocked("head changed; reconcile before another write")
            backend.cas(m["target"], m["commit"], m["base"])
            if not backend.ancestor(m["commit"], backend.head(m["target"])):
                raise Blocked("unknown result; retain writing state")
            c.execute("UPDATE requests SET state='committed',owner=NULL WHERE package=?", (package,))
            self.record(c, package, "committed", m["commit"])

    def recover(self, package, backend):
        with self.tx() as c:
            r = self.row(c, package)
            if r["state"] == "committed":
                return "committed"
            if r["state"] != "writing":
                raise Blocked("not an uncertain write")
            m = self.payload(r)
            backend.verify(m, r["patch"])
            head = backend.head(m["target"])
            if backend.ancestor(m["commit"], head):
                state = "committed"
            elif head != m["base"] and backend.ancestor(m["base"], head):
                # Fast-forward-only fixture: original CAS can no longer win.
                state = "blocked"
            else:
                raise Blocked("unresolved writer; no auto-reclaim")
            c.execute("UPDATE requests SET state=?,owner=NULL WHERE package=?", (state, package))
            self.record(c, package, state, head)
            return state
