"""Isolated infrastructure tests; never touch a remote or production branch."""
import concurrent.futures
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from writer_probe import Queue, LocalGit, Blocked, sha256

DESIGN = "37599d65c8f9a9deb98c39bc001d4713a56d094d"


class WriterTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.repo = self.root / "git"
        self.repo.mkdir()
        self.git("init", "-q")
        self.git("config", "user.email", "fixture@example.invalid")
        self.git("config", "user.name", "fixture")
        (self.repo / "test.txt").write_text("base\n")
        self.git("add", "test.txt")
        self.git("commit", "-qm", "base")
        self.base = self.git("rev-parse", "HEAD").strip().decode()
        self.git("branch", "fixture-dev", self.base)
        self.git("branch", "fixture-target", self.base)
        self.backend = LocalGit(self.repo)
        self.db = self.root / "queue.sqlite"
        self.q = Queue(self.db)
        self.a = self.candidate("A", "one\n")
        self.b = self.candidate("B", "two\n")

    def git(self, *args):
        return subprocess.check_output(["git", "-C", str(self.repo), *args], stderr=subprocess.STDOUT)

    def candidate(self, name, body, target="development"):
        self.git("checkout", "--detach", "-q", self.base)
        (self.repo / "test.txt").write_text(body)
        self.git("add", "test.txt")
        self.git("commit", "-qm", name)
        commit = self.git("rev-parse", "HEAD").strip().decode()
        tree = self.git("rev-parse", "HEAD^{tree}").strip().decode()
        patch = self.git("diff", "--binary", self.base, commit)
        evidence = ("fixture-only evidence " + name).encode()
        m = {"repository": "cyllor/CyxiaOS", "design_commit": DESIGN,
             "package_id": name, "request_id": "req-"+name, "run_id": "run-"+name,
             "target": target, "base": self.base, "commit": commit, "tree": tree,
             "patch_sha256": sha256(patch), "evidence_sha256": sha256(evidence),
             "test_tree": tree}
        return m, patch, evidence

    def ready(self, c):
        m, p, e = c
        self.q.submit(m, p, e)
        self.q.validate(m["package_id"], self.backend)
        self.q.authorize(m["package_id"], m["tree"], "fixture-review")
        return m["package_id"]

    def test_persistence_after_reopen(self):
        self.q.submit(*self.a)
        self.q.submit(*self.b)
        q2 = Queue(self.db)
        self.assertEqual(q2.state("A"), "queued")
        self.assertEqual(q2.state("B"), "queued")

    def test_exact_duplicate_idempotent(self):
        self.q.submit(*self.a)
        self.q.submit(*self.a)
        self.assertEqual(self.q.count(), 1)

    def test_package_identity_collision_rejected(self):
        self.q.submit(*self.a)
        m,p,e = self.b
        m = dict(m, package_id="A")
        with self.assertRaises(Blocked): self.q.submit(m,p,e)
        self.assertEqual(self.q.count(), 1)

    def test_bad_patch_digest(self):
        m,p,e = self.a
        with self.assertRaises(Blocked): self.q.submit(m,p+b"bad",e)
        self.assertEqual(self.q.count(), 0)

    def test_bad_evidence_digest(self):
        m,p,e = self.a
        with self.assertRaises(Blocked): self.q.submit(m,p,e+b"bad")

    def test_wrong_tree_rejected(self):
        m,p,e = self.a
        bad = dict(m,tree=self.b[0]["tree"],test_tree=self.b[0]["tree"])
        self.q.submit(bad,p,e)
        with self.assertRaises(Blocked): self.q.validate("A",self.backend)

    def test_wrong_patch_with_valid_digest_rejected(self):
        m,p,e = self.a
        other = self.b[1]
        self.q.submit(dict(m,patch_sha256=sha256(other)),other,e)
        with self.assertRaises(Blocked): self.q.validate("A",self.backend)

    def test_no_self_authorization(self):
        m,p,e = self.a
        with self.assertRaises(Blocked): self.q.submit(dict(m,state="authorized"),p,e)
        self.q.submit(m,p,e)
        with self.assertRaises(Blocked): self.q.claim("A")
        with self.assertRaises(Blocked): self.q.authorize("A",m["tree"],"fixture-review")

    def test_wrong_review_tree_rejected(self):
        self.q.submit(*self.a)
        self.q.validate("A",self.backend)
        with self.assertRaises(Blocked): self.q.authorize("A",self.b[0]["tree"],"fixture-review")

    def test_concurrent_claim_one_writer(self):
        self.ready(self.a); self.ready(self.b)
        def claim(pkg):
            try: return Queue(self.db).claim(pkg)
            except Blocked: return None
        with concurrent.futures.ThreadPoolExecutor(2) as ex:
            claims = list(ex.map(claim,["A","B"]))
        self.assertEqual(sum(x is not None for x in claims),1)

    def test_wrong_claim_token(self):
        self.ready(self.a); self.q.claim("A")
        with self.assertRaises(Blocked): self.q.execute("A","wrong",self.backend)
        self.assertEqual(self.backend.head("development"),self.base)

    def test_real_cas_stale_ref(self):
        self.ready(self.a); self.ready(self.b)
        token=self.q.claim("A")
        self.backend.cas("development",self.b[0]["commit"],self.base)
        with self.assertRaises(Blocked): self.q.execute("A",token,self.backend)
        self.assertEqual(self.q.recover("A",self.backend),"blocked")
        self.assertEqual(self.backend.head("development"),self.b[0]["commit"])

    def test_commit_and_no_duplicate(self):
        self.ready(self.a); t=self.q.claim("A")
        self.q.execute("A",t,self.backend)
        self.assertEqual(self.q.state("A"),"committed")
        self.assertEqual(self.backend.head("development"),self.a[0]["commit"])
        self.q.submit(*self.a)
        with self.assertRaises(Blocked): self.q.claim("A")

    def test_recover_after_ref_write_before_journal(self):
        self.ready(self.a); self.q.claim("A")
        self.backend.cas("development",self.a[0]["commit"],self.base)
        self.assertEqual(Queue(self.db).recover("A",self.backend),"committed")
        self.assertEqual(self.backend.head("development"),self.a[0]["commit"])

    def test_uncertain_crash_before_write_remains_fenced(self):
        self.ready(self.a); self.ready(self.b); self.q.claim("A")
        q2=Queue(self.db)
        with self.assertRaises(Blocked): q2.recover("A",self.backend)
        self.assertEqual(q2.state("A"),"writing")
        with self.assertRaises(Blocked): q2.claim("B")

    def test_target_requires_separate_pr_adapter(self):
        c=self.candidate("T","target\n","target-pr")
        self.ready(c)
        with self.assertRaises(Blocked): self.q.claim("T")
        self.assertEqual(self.backend.head("target-pr"),self.base)

    def test_repository_allowlist(self):
        m,p,e=self.a
        with self.assertRaises(Blocked): self.q.submit(dict(m,repository="other/repo"),p,e)

    def test_test_tree_identity(self):
        m,p,e=self.a
        with self.assertRaises(Blocked): self.q.submit(dict(m,test_tree=self.b[0]["tree"]),p,e)


    def test_new_file_omission_rejected(self):
        self.git("checkout", "--detach", "-q", self.a[0]["commit"])
        (self.repo / "added.txt").write_text("new file must be included\n")
        self.git("add", "added.txt")
        self.git("commit", "--amend", "-qm", "A-with-new-file")
        commit = self.git("rev-parse", "HEAD").strip().decode()
        tree = self.git("rev-parse", "HEAD^{tree}").strip().decode()
        m,p,e = self.a
        self.q.submit(dict(m,commit=commit,tree=tree,test_tree=tree),p,e)
        with self.assertRaises(Blocked): self.q.validate("A",self.backend)
        self.assertEqual(self.q.state("A"),"rejected")

    def test_replace_ref_cannot_substitute_tested_tree(self):
        a, _, _ = self.a
        b, patch, evidence = self.b
        self.git("replace", a["commit"], b["commit"])
        forged = dict(b, commit=a["commit"])
        self.q.submit(forged, patch, evidence)
        with self.assertRaises(Blocked):
            self.q.validate("B", self.backend)
        self.assertEqual(self.q.state("B"), "rejected")
        self.assertEqual(self.backend.head("development"), self.base)

    def test_replace_ref_cannot_forge_recovery_ancestry(self):
        self.ready(self.a)
        self.q.claim("A")
        self.backend.cas("development", self.b[0]["commit"], self.base)
        # B is a sibling of A. A replacement object pretends B descends from A.
        self.git("replace", "--graft", self.b[0]["commit"], self.a[0]["commit"])
        self.assertEqual(self.q.recover("A", self.backend), "blocked")
        self.assertEqual(self.backend.head("development"), self.b[0]["commit"])

    def test_legacy_graft_cannot_forge_commit_parent(self):
        a, _, _ = self.a
        b, _, _ = self.b
        # An actual child of A cannot pass the required exact single-parent check as a child of base.
        self.git("checkout", "--detach", "-q", a["commit"])
        (self.repo / "test.txt").write_text("child of A\n")
        self.git("add", "test.txt")
        self.git("commit", "-qm", "child")
        child = self.git("rev-parse", "HEAD").strip().decode()
        tree = self.git("rev-parse", "HEAD^{tree}").strip().decode()
        patch = self.git("diff", "--binary", self.base, child)
        evidence = b"fixture-only evidence graft"
        (self.repo / ".git/info/grafts").write_text(child + " " + self.base + "\n")
        forged = dict(b, commit=child, tree=tree, test_tree=tree,
                      patch_sha256=sha256(patch), evidence_sha256=sha256(evidence))
        self.q.submit(forged, patch, evidence)
        with self.assertRaises(Blocked):
            self.q.validate("B", self.backend)
        self.assertEqual(self.q.state("B"), "rejected")

    def test_request_id_collision(self):
        self.q.submit(*self.a)
        m,p,e=self.b
        with self.assertRaises(Blocked): self.q.submit(dict(m,request_id=self.a[0]["request_id"]),p,e)

    def test_unknown_after_write_reconciles(self):
        self.ready(self.a); t=self.q.claim("A")
        class UnknownAfterCAS(LocalGit):
            def cas(self,target,new,expected):
                super().cas(target,new,expected)
                raise Blocked("simulated lost acknowledgement")
        with self.assertRaises(Blocked): self.q.execute("A",t,UnknownAfterCAS(self.repo))
        self.assertEqual(self.q.state("A"),"writing")
        self.assertEqual(self.q.recover("A",self.backend),"committed")

    def child_crash(self, after):
        import sys
        # Exit without Python cleanup in a distinct process, with a real local Git CAS.
        program = ("import os,sys; from writer_probe import Queue,LocalGit; "
                   "q=Queue(sys.argv[1]); q.claim('A'); "
                   + ("LocalGit(sys.argv[2]).cas('development',sys.argv[3],sys.argv[4]); " if after else "")
                   + "os._exit(17)")
        env=dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parent))
        p=subprocess.run([sys.executable,"-B","-c",program,str(self.db),str(self.repo),
                          self.a[0]["commit"],self.base],env=env,timeout=20)
        self.assertEqual(p.returncode,17)

    def test_abrupt_process_exit_before_write(self):
        self.ready(self.a); self.ready(self.b); self.child_crash(False)
        q2=Queue(self.db)
        with self.assertRaises(Blocked): q2.recover("A",self.backend)
        with self.assertRaises(Blocked): q2.claim("B")
        self.assertEqual(self.backend.head("development"),self.base)

    def test_abrupt_process_exit_after_write(self):
        self.ready(self.a); self.child_crash(True)
        q2=Queue(self.db)
        self.assertEqual(q2.recover("A",self.backend),"committed")
        self.assertEqual(self.backend.head("development"),self.a[0]["commit"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
