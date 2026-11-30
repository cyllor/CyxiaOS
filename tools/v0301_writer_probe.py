"""Isolated CyxDev writer protocol probe. NOT a production writer.

Uses only an expendable local Git repository and SQLite journal. No remote,
credentials, workflow dispatch or production ref support. An external trusted
approval verifier, durable server queue and protected sole writer remain needed.
"""
import hashlib
import json
import os
import re
import sqlite3
import subprocess
import tempfile
from pathlib import Path

REPO = "cyllor/CyxiaOS"
REF = "refs/heads/probe"
DESIGN = "37599d65c8f9a9deb98c39bc001d4713a56d094d"
FIELDS = set("repository ref design package request run base commit tree test_tree patch_sha256 evidence_sha256 dependencies".split())


def digest(data):
    return hashlib.sha256(data).hexdigest()


def canonical(m):
    return json.dumps(m, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


class Denied(ValueError):
    pass


class Probe:
    def __init__(self, repo, db, approve=None):
        self.repo = Path(repo).resolve()
        # Prevent accidental use in a real working tree or any remote-backed repo.
        if not (self.repo / ".writer-probe-fixture").is_file():
            raise Denied("fixture marker required")
        if self.git("remote").strip():
            raise Denied("remote-backed repository forbidden")
        self.db = sqlite3.connect(db, timeout=20, isolation_level=None)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS q (
              package TEXT PRIMARY KEY, request TEXT UNIQUE NOT NULL,
              manifest TEXT NOT NULL, patch BLOB NOT NULL, evidence BLOB NOT NULL,
              state TEXT NOT NULL, reason TEXT NOT NULL DEFAULT '');
            CREATE TABLE IF NOT EXISTS journal (
              seq INTEGER PRIMARY KEY, package TEXT NOT NULL,
              state TEXT NOT NULL, reason TEXT NOT NULL);
        """)
        self.approve = approve or (lambda m, e: False)

    def git(self, *args, data=None, index=None, check=True):
        env = dict(os.environ)
        for k in list(env):
            if k.startswith("GIT_"):
                del env[k]
        if index:
            env["GIT_INDEX_FILE"] = str(index)
        p = subprocess.run(["git", "-c", "core.hooksPath=/dev/null", "-C", str(self.repo), *args],
                           env=env, input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if check and p.returncode:
            raise Denied("git rejected: " + p.stderr.decode(errors="replace")[:300])
        return p.stdout.decode().strip() if check else p.returncode

    def close(self):
        self.db.close()

    def head(self):
        return self.git("rev-parse", "--verify", REF)

    def transition(self, package, state, reason=""):
        self.db.execute("UPDATE q SET state=?,reason=? WHERE package=?", (state, reason, package))
        self.db.execute("INSERT INTO journal(package,state,reason) VALUES(?,?,?)", (package, state, reason))

    def state(self, package):
        row = self.db.execute("SELECT state FROM q WHERE package=?", (package,)).fetchone()
        return row[0] if row else None

    def enqueue(self, m, patch, evidence):
        if set(m) != FIELDS or (m["repository"], m["ref"], m["design"]) != (REPO, REF, DESIGN):
            raise Denied("wrong manifest scope")
        for k in ("package", "request", "run"):
            if not isinstance(m[k], str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,96}", m[k]):
                raise Denied("invalid identifier")
        for k in ("base", "commit", "tree", "test_tree"):
            if not isinstance(m[k], str) or not re.fullmatch(r"[0-9a-f]{40}", m[k]):
                raise Denied("invalid git identity")
        deps = m["dependencies"]
        if (not isinstance(deps, list) or not all(isinstance(d, str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,96}", d) for d in deps)
                or len(set(deps)) != len(deps) or m["package"] in deps):
            raise Denied("invalid dependencies")
        if (not isinstance(patch, bytes) or not isinstance(evidence, bytes) or not patch or not evidence
                or digest(patch) != m["patch_sha256"] or digest(evidence) != m["evidence_sha256"]):
            raise Denied("missing or mismatched evidence bytes")
        self.db.execute("BEGIN IMMEDIATE")
        try:
            row = self.db.execute("SELECT manifest,patch,evidence FROM q WHERE package=? OR request=?", (m["package"], m["request"])).fetchone()
            if row:
                if row != (canonical(m), patch, evidence):
                    raise Denied("package/request identity collision")
            else:
                self.db.execute("INSERT INTO q(package,request,manifest,patch,evidence,state) VALUES(?,?,?,?,?,'queued')",
                                (m["package"], m["request"], canonical(m), patch, evidence))
                self.db.execute("INSERT INTO journal(package,state,reason) VALUES(?,'queued','')", (m["package"],))
            self.db.commit()
        except BaseException:
            self.db.rollback()
            raise
        return self.state(m["package"])

    def validate(self, m, patch, evidence):
        if digest(patch) != m["patch_sha256"] or digest(evidence) != m["evidence_sha256"]:
            raise Denied("stored bytes changed")
        if self.git("rev-list", "--parents", "-n", "1", m["commit"]).split() != [m["commit"], m["base"]]:
            raise Denied("not an exact direct child")
        if self.git("rev-parse", m["commit"] + "^{tree}") != m["tree"] or m["test_tree"] != m["tree"]:
            raise Denied("commit/test tree mismatch")
        with tempfile.TemporaryDirectory() as d:
            index = Path(d) / "index"
            self.git("read-tree", m["base"], index=index)
            self.git("apply", "--cached", "--binary", "--whitespace=error", "-", data=patch, index=index)
            if self.git("write-tree", index=index) != m["tree"]:
                raise Denied("patch reconstruction tree mismatch")
        self.git("diff", "--check", m["base"], m["commit"])

    def process(self, package, stop_before_ref=False, stop_after_ref=False):
        """Crash switches are fixture-only; no automatic retry of uncertain write."""
        self.db.execute("BEGIN IMMEDIATE")
        try:
            row = self.db.execute("SELECT manifest,patch,evidence,state FROM q WHERE package=?", (package,)).fetchone()
            if not row:
                raise Denied("unknown package")
            raw, patch, evidence, state = row
            if state != "queued" or self.db.execute("SELECT 1 FROM q WHERE state='writing'").fetchone():
                self.db.commit()
                return state
            m = json.loads(raw)
            if any(self.state(d) != "committed" for d in m["dependencies"]):
                self.db.commit()
                return "queued"
            try:
                self.validate(m, patch, evidence)
                self.transition(package, "validated")
                if not self.approve(m, evidence):
                    raise Denied("trusted approval unavailable")
                self.transition(package, "authorized")
                if self.head() != m["base"]:
                    self.transition(package, "blocked", "stale base; re-review required")
                else:
                    self.transition(package, "writing")
            except Denied as exc:
                self.transition(package, "rejected", str(exc))
            self.db.commit()
        except BaseException:
            self.db.rollback()
            raise
        if self.state(package) != "writing" or stop_before_ref:
            return self.state(package)
        # No force, only local fixture CAS. A second process sees writing and waits.
        result = self.git("update-ref", REF, m["commit"], m["base"], check=False)
        if stop_after_ref:
            return "writing"
        self.db.execute("BEGIN IMMEDIATE")
        try:
            # A reported failure is not assumed to mean no side effect.
            state = self.reconcile_locked(package, m, "ref command exit=" + str(result))
            self.db.commit()
            return state
        except BaseException:
            self.db.rollback()
            raise

    def reconcile_locked(self, package, m, reason):
        if self.git("merge-base", "--is-ancestor", m["commit"], self.head(), check=False) == 0:
            state = "committed"
        else:
            state = "blocked"
        self.transition(package, state, reason)
        return state

    def recover_after_executor_stopped(self, package):
        """Local fixture recovery only. Caller must establish executor termination.

        No lease takeover or timeout-based recovery is implemented here.
        """
        self.db.execute("BEGIN IMMEDIATE")
        try:
            row = self.db.execute("SELECT manifest,state FROM q WHERE package=?", (package,)).fetchone()
            if not row or row[1] != "writing":
                raise Denied("not an uncertain write")
            state = self.reconcile_locked(package, json.loads(row[0]), "recovery readback; no retry")
            self.db.commit()
            return state
        except BaseException:
            self.db.rollback()
            raise
