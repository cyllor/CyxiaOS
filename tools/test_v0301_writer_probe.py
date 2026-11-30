import os
import sys
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path

from v0301_writer_probe import DESIGN, REPO, REF, Denied, Probe, digest


class WriterProbeTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.repo = Path(self.tmp.name) / "repo"
        self.repo.mkdir()
        self.db = Path(self.tmp.name) / "queue.db"
        self.git("init", "-q")
        self.git("config", "user.email", "fixture@example.invalid")
        self.git("config", "user.name", "Writer probe fixture")
        (self.repo / ".writer-probe-fixture").touch()
        (self.repo / "base.txt").write_text("base\n")
        self.git("add", "base.txt")
        self.git("commit", "-qm", "base")
        self.base = self.git("rev-parse", "HEAD")
        self.git("update-ref", REF, self.base)
        self.p = self.open()

    def tearDown(self):
        self.p.close()
        self.tmp.cleanup()

    def git(self, *args):
        return subprocess.check_output(["git", "-C", str(self.repo), *args]).decode().strip()

    def open(self, approved=True):
        # Test-only trust oracle. Not a real signature or approval verification.
        return Probe(self.repo, self.db, (lambda m, e: e == b"fixture proof") if approved else None)

    def candidate(self, name, base=None, deps=None):
        base = base or self.base
        self.git("checkout", "-q", "--detach", base)
        (self.repo / (name + ".txt")).write_text(name + "\n")
        self.git("add", name + ".txt")
        self.git("commit", "-qm", name)
        commit = self.git("rev-parse", "HEAD")
        tree = self.git("rev-parse", "HEAD^{tree}")
        patch = subprocess.check_output(["git", "-C", str(self.repo), "diff", "--binary", base, commit])
        e = b"fixture proof"
        m = dict(repository=REPO, ref=REF, design=DESIGN, package=name, request="req-"+name, run="run-1",
                 base=base, commit=commit, tree=tree, test_tree=tree, patch_sha256=digest(patch),
                 evidence_sha256=digest(e), dependencies=deps or [])
        return m, patch, e

    def test_complete_and_idempotent(self):
        m, p, e = self.candidate("a")
        self.assertEqual(self.p.enqueue(m,p,e), "queued")
        self.assertEqual(self.p.process("a"), "committed")
        self.assertEqual(self.p.head(), m["commit"])
        self.assertEqual(self.p.enqueue(m,p,e), "committed")
        self.assertEqual(self.p.process("a"), "committed")
        self.assertEqual(self.p.db.execute("SELECT state FROM journal WHERE package='a' ORDER BY seq").fetchall(),
                         [(x,) for x in ("queued","validated","authorized","writing","committed")])

    def test_durable_queued_on_restart(self):
        self.p.enqueue(*self.candidate("a"))
        self.p.close(); self.p = self.open()
        self.assertEqual(self.p.state("a"), "queued")
        self.assertEqual(self.p.process("a"), "committed")

    def test_wrong_scope_and_digest(self):
        m,p,e = self.candidate("a")
        for key,val in [("ref","refs/heads/CyxiaOS-V0.30"),("repository","other/repo"),("design","0"*40),("patch_sha256","0"*64),("evidence_sha256","0"*64)]:
            with self.subTest(key=key), self.assertRaises(Denied):
                self.p.enqueue(dict(m, **{key:val}),p,e)
        self.assertEqual(self.p.head(),self.base)

    def test_identity_collision(self):
        m,p,e = self.candidate("a")
        self.p.enqueue(m,p,e)
        for changed in [dict(m, run="run-2"),dict(m,package="b")]:
            with self.assertRaises(Denied): self.p.enqueue(changed,p,e)

    def test_missing_approval(self):
        self.p.enqueue(*self.candidate("a"))
        self.p.close(); self.p = self.open(False)
        self.assertEqual(self.p.process("a"),"rejected")
        self.assertEqual(self.p.head(),self.base)

    def test_test_tree_mismatch(self):
        m,p,e = self.candidate("a")
        self.p.enqueue(dict(m,test_tree="0"*40),p,e)
        self.assertEqual(self.p.process("a"),"rejected")

    def test_patch_tree_mismatch(self):
        m,p,e = self.candidate("a")
        _,other,_ = self.candidate("b")
        self.p.enqueue(dict(m,patch_sha256=digest(other)),other,e)
        self.assertEqual(self.p.process("a"),"rejected")

    def test_exact_parent(self):
        m,p,e = self.candidate("a")
        b,_,_ = self.candidate("b",m["commit"])
        self.p.enqueue(dict(m,commit=b["commit"],tree=b["tree"],test_tree=b["tree"]),p,e)
        self.assertEqual(self.p.process("a"),"rejected")

    def test_dependencies(self):
        a = self.candidate("a")
        b = self.candidate("b",a[0]["commit"],["a"])
        self.p.enqueue(*a); self.p.enqueue(*b)
        self.assertEqual(self.p.process("b"),"queued")
        self.assertEqual(self.p.process("a"),"committed")
        self.assertEqual(self.p.process("b"),"committed")

    def test_stale_base(self):
        a = self.candidate("a"); b = self.candidate("b")
        self.p.enqueue(*a); self.p.enqueue(*b)
        self.assertEqual(self.p.process("a"),"committed")
        self.assertEqual(self.p.process("b"),"blocked")
        self.assertEqual(self.p.head(),a[0]["commit"])

    def test_competing_workers(self):
        a = self.candidate("a"); b = self.candidate("b")
        self.p.enqueue(*a); self.p.enqueue(*b)
        barrier = threading.Barrier(2); out = []; errors=[]
        def worker(name):
            q = self.open()
            try:
                barrier.wait(10); out.append(q.process(name))
            except BaseException as e: errors.append(e)
            finally: q.close()
        ts=[threading.Thread(target=worker,args=(n,)) for n in ("a","b")]
        for t in ts: t.start()
        for t in ts: t.join(30)
        self.assertFalse(errors); self.assertFalse(any(t.is_alive() for t in ts))
        self.assertEqual(out.count("committed"),1)
        loser = "a" if self.p.state("a") != "committed" else "b"
        if self.p.state(loser)=="queued": self.p.process(loser)
        self.assertEqual(self.p.state(loser),"blocked")

    def test_recovery_after_write(self):
        m,p,e = self.candidate("a"); self.p.enqueue(m,p,e)
        self.assertEqual(self.p.process("a",stop_after_ref=True),"writing")
        self.assertEqual(self.p.head(),m["commit"])
        self.p.close(); self.p=self.open()
        self.assertEqual(self.p.recover_after_executor_stopped("a"),"committed")
        self.assertEqual(self.p.process("a"),"committed")

    def test_recovery_before_write(self):
        self.p.enqueue(*self.candidate("a"))
        self.assertEqual(self.p.process("a",stop_before_ref=True),"writing")
        self.p.close(); self.p=self.open()
        self.assertEqual(self.p.recover_after_executor_stopped("a"),"blocked")
        self.assertEqual(self.p.head(),self.base)
        self.assertEqual(self.p.process("a"),"blocked")

    def test_pending_writer_does_not_get_stolen(self):
        self.p.enqueue(*self.candidate("a")); self.p.enqueue(*self.candidate("b"))
        self.p.process("a",stop_before_ref=True)
        self.assertEqual(self.p.process("b"),"queued")
        self.assertEqual(self.p.head(),self.base)

    def test_abrupt_process_exit_after_ref(self):
        m,p,e = self.candidate("a"); self.p.enqueue(m,p,e)
        env = dict(os.environ, PYTHONPATH=str(Path(__file__).parent.resolve()))
        script = ("import os,sys; from v0301_writer_probe import Probe; "
                  "p=Probe(sys.argv[1],sys.argv[2],lambda m,e: e==b'fixture proof'); "
                  "assert p.process('a',stop_after_ref=True)=='writing'; os._exit(42)")
        child=subprocess.run([sys.executable,"-c",script,str(self.repo),str(self.db)],env=env)
        self.assertEqual(child.returncode,42)
        self.assertEqual(self.p.state("a"),"writing")
        self.assertEqual(self.p.head(),m["commit"])
        self.assertEqual(self.p.recover_after_executor_stopped("a"),"committed")

    def test_external_head_change_on_recovery(self):
        a=self.candidate("a"); b=self.candidate("b")
        self.p.enqueue(*a); self.p.process("a",stop_before_ref=True)
        self.git("update-ref",REF,b[0]["commit"],self.base)
        self.assertEqual(self.p.recover_after_executor_stopped("a"),"blocked")
        self.assertEqual(self.p.head(),b[0]["commit"])

    def test_remote_backed_repo_denied(self):
        self.git("remote","add","origin","https://example.invalid/repo.git")
        with self.assertRaises(Denied): self.open()


if __name__ == "__main__": unittest.main()
