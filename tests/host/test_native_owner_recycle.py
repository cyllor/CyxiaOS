"""Execute the production endpoint replay-lane retirement guard.

The surrounding Group is an explicit lifecycle seam. Real scheduler, D02,
Context destruction and TLS are verified by their own native thread trial;
this suite checks that endpoint custody cannot be discarded by a new actor or
session, including before a terminal child receipt exists.
"""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).parent))
from test_linux_process_owner import item

SOURCE = ROOT / "kernel/src/arch/aarch64/production/signed_business/task_services/native_owner.rs"


def harness():
    method = "\n".join(item(SOURCE.read_text(), name) for name in (
        "pub(super) fn native_owner_can_recycle_child(",
        "pub(super) fn native_owner_recycle_child("))
    return r'''
mod owner {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    struct Identity { id: u64, generation: u64 }
    impl Identity { fn valid(self) -> bool { self.id != 0 && self.generation != 0 } }
    #[derive(Clone, Copy)]
    struct Space { actor: Identity }
    struct State { last_request: [u64; 2], last_session: [u64; 2], actors: [Option<Identity>; 2], pending: Option<()> }
    #[derive(Clone, Copy)]
    struct ChildReceipt { terminal: Option<(i32, u64)> }
    struct Group {
        owner: Space, child: Space, current: Identity, native_owner: State,
        pending: Option<()>, join: Option<()>, receipt: Option<ChildReceipt>,
    }
    impl Group {
        fn runtime_current_actor(&self) -> Identity { self.current }
''' + method + r'''
    }
    const PARENT: Identity = Identity { id: 258, generation: 7 };
    const CHILD: Identity = Identity { id: 288, generation: 7 };
    fn group() -> Group {
        Group { owner: Space { actor: PARENT }, child: Space { actor: CHILD },
            current: PARENT, native_owner: State { last_request: [101, 87],
                last_session: [11, 11], actors: [Some(PARENT), Some(CHILD)], pending: None },
            pending: None, join: None,
            receipt: Some(ChildReceipt { terminal: Some((0, 999)) }) }
    }
    fn rejected(g: &mut Group, actor: Identity) {
        assert!(!g.native_owner_recycle_child(actor));
        assert_eq!(g.native_owner.last_request, [101, 87]);
        assert_eq!(g.native_owner.last_session, [11, 11]);
        assert_eq!(g.native_owner.actors, [Some(PARENT), Some(CHILD)]);
    }
    #[test]
    fn ended_lane_can_rebind_without_erasing_parent_frontier() {
        let mut g = group();
        assert!(g.native_owner_recycle_child(CHILD));
        assert_eq!(g.native_owner.last_request, [101, 0]);
        assert_eq!(g.native_owner.last_session, [11, 0]);
        assert_eq!(g.native_owner.actors, [Some(PARENT), None]);
        assert!(g.receipt.unwrap().terminal.is_some());
    }
    #[test]
    fn pending_owner_request_is_never_discarded() {
        let mut g = group(); g.native_owner.pending = Some(());
        rejected(&mut g, CHILD);
        assert!(g.native_owner.pending.is_some());
    }
    #[test]
    fn constructor_and_join_obligations_prevent_rebinding() {
        let mut g = group(); g.pending = Some(()); rejected(&mut g, CHILD);
        let mut g = group(); g.join = Some(()); rejected(&mut g, CHILD);
    }
    #[test]
    fn missing_or_nonterminal_receipt_keeps_old_replay_lane() {
        let mut g = group(); g.receipt = None; rejected(&mut g, CHILD);
        let mut g = group(); g.receipt.as_mut().unwrap().terminal = None;
        rejected(&mut g, CHILD);
    }
    #[test]
    fn old_child_cannot_clear_its_own_lane_or_the_parents_lane() {
        let mut g = group(); g.current = CHILD; rejected(&mut g, CHILD);
        rejected(&mut group(), PARENT);
        rejected(&mut group(), Identity { id: CHILD.id + 1, ..CHILD });
        rejected(&mut group(), Identity { generation: CHILD.generation + 1, ..CHILD });
        rejected(&mut group(), Identity { id: 0, ..CHILD });
    }
    #[test]
    fn matching_child_from_a_different_epoch_is_not_a_terminal_proof() {
        let mut g = group(); g.child.actor.generation += 1;
        let changed = g.child.actor;
        rejected(&mut g, changed);
    }
}
'''


class NativeOwnerRecycleTests(unittest.TestCase):
    def test_production_replay_lane_guard(self):
        compiler = os.environ.get("RUSTC", str(Path.home() / ".cargo/bin/rustc"))
        with tempfile.TemporaryDirectory(prefix="cyx-owner-recycle-") as temp:
            root = Path(temp)
            source, binary = root / "guard.rs", root / "guard"
            source.write_text(harness())
            result = subprocess.run([compiler, "--edition=2024", "--test", str(source),
                                     "-o", str(binary)], capture_output=True, text=True, timeout=90)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            run = subprocess.run([str(binary)], capture_output=True, text=True, timeout=30)
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            self.assertIn("6 passed", run.stdout)


if __name__ == "__main__":
    unittest.main()
