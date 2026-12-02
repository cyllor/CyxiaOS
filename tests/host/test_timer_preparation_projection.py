"""D07 preparation shares one immutable platform view without weakening live checks."""
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]


def function(source: str, signature: str) -> str:
    """Extract a top-level Rust function through its unindented closing brace."""
    start = source.index(signature)
    end = source.index("\n}\n", start) + 2
    return source[start:end]


class TimerPreparationProjection(unittest.TestCase):
    def test_single_snapshot_projection_and_live_revalidation(self):
        platform = (ROOT / "kernel/src/platform/virt/domain_platform.rs").read_text()
        control = (ROOT / "kernel/src/runtime/control/domain_control.rs").read_text()
        policy = (ROOT / "crates/prototype/src/policy.rs").read_text()

        start = platform.index("#[derive(Clone, Copy)]\npub(crate) struct TimerPreparation")
        end = platform.index("fn control_current(", start)
        projection = platform[start:end]

        self.assertEqual(
            projection.count("inspect_view("),
            1,
            "D07 preparation reacquired the platform owner view",
        )
        for required in [
            "view.soft_timers == 0",
            "view.measurement_core != CORE_GENERATION.load(Ordering::Acquire)",
            "DomainObservation::complete(view.timer.ok_or(Error::NotReady)?)",
            ".filter(|(_, stamp, _)| stamp.live(at))",
            "collect_legal_actions(options, output",
            "TargetFeatures::default()",
        ]:
            self.assertIn(required, projection)
        self.assertNotIn("control_legal(", projection)
        self.assertNotIn("now_ns()", projection)

        normal = function(control, "fn next_normal(")
        self.assertEqual(
            normal.count("crate::domain_platform::timer_preparation("),
            1,
            "normal preparation must create exactly one D07 projection",
        )
        for required in [
            "(f.domain, f.kind) == (7, 1)",
            "preparation.current()",
            "preparation.observation()",
            "preparation.legal_options(eligible, &mut legal)",
            "preparation.target_features(action)",
            "(f.legal_options)(eligible, target, wall_started, &mut legal)",
            "(f.target_features)(action, target)",
        ]:
            self.assertIn(required, normal)

        registration = function(platform, "pub fn register_control(")
        self.assertIn("legal: control_legal", registration)
        self.assertIn("control_legal(action, key, now_ns())?", registration)
        self.assert_live_validation(control, policy)

    def assert_live_validation(self, control: str, policy: str):
        # The implementation now accepts a generic PlanView. Anchor the
        # concrete native Executor implementation, not its helper impl.
        executor = control[
            control.index("impl<S: PublicationScope, P: PlanView> policy::Executor<P> for Executor<'_, S> {"):
        ]
        check = executor[executor.index("    fn check("):executor.index("    fn prepare(")]
        revalidate = executor[
            executor.index("    fn revalidate("):executor.index("    fn publish(")
        ]
        validate = policy[
            policy.index("    fn validate<P: PlanView, E: Executor<P>>("):
            policy.index("    pub fn submit<E: Executor, C: Clock>(")
        ]
        self.assertIn("executor.check(d, set, now)?;", validate)
        self.assertIn("for (index, d) in plan.iter().enumerate()", validate)
        self.assertEqual(policy.count("self.validate(plan,"), 2)
        first = "self.validate(plan, first.wall_ns, &mut registered, executor)?;"
        prepare = "executor.prepare(plan, next_version)?;"
        second = "self.validate(plan, now.wall_ns, &mut registered, executor)?;"
        callback = "executor.revalidate(plan, now.wall_ns)?;"
        publish = "executor.publish(plan, next_version, commit_ns.wall_ns)?;"
        for step in (first, prepare, second, callback, publish):
            self.assertEqual(policy.count(step), 1)
        self.assertEqual(
            [policy.index(step) for step in (first, prepare, second, callback, publish)],
            sorted(policy.index(step) for step in (first, prepare, second, callback, publish)),
            "Registry lost the ordered live validation before and after prepare",
        )
        self.assertIn(
            "self.scope.legal(f, d.action, d.envelope.target, now)?;",
            check,
            "native Registry check lost the live family legality callback",
        )
        self.assertNotIn("self.scope.legal(", revalidate)
        self.assertIn("strict superset of the old body here", revalidate)

    def test_rejects_missing_or_reordered_live_checks(self):
        control = (ROOT / "kernel/src/runtime/control/domain_control.rs").read_text()
        policy = (ROOT / "crates/prototype/src/policy.rs").read_text()
        self.assert_live_validation(control, policy)
        first = "self.validate(plan, first.wall_ns, &mut registered, executor)?;"
        second = "self.validate(plan, now.wall_ns, &mut registered, executor)?;"
        prepare = "executor.prepare(plan, next_version)?;"
        for mutant_control, mutant_policy in (
            (control, policy.replace(first, "", 1)),
            (control, policy.replace(second, "", 1)),
            (control, policy.replace(second, first, 1)),
            (control, policy.replace(prepare, "__PREPARE__", 1).replace(second, prepare, 1).replace("__PREPARE__", second, 1)),
            (control, policy.replace("executor.check(d, set, now)?;", "", 1)),
            (control.replace("self.scope.legal(f, d.action, d.envelope.target, now)?;", "", 1), policy),
        ):
            with self.subTest(mutant=mutant_policy != policy):
                self.assertNotEqual((mutant_control, mutant_policy), (control, policy))
                with self.assertRaises(AssertionError):
                    self.assert_live_validation(mutant_control, mutant_policy)



if __name__ == "__main__":
    unittest.main()
