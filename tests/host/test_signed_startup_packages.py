"""Run the real startup authorization and FILE publication functions on host.

The signature facade models independent, indivisible authentication work and
failure. It checks prepayment and publication order; it is not a cryptographic
or native timing oracle. Set CYXIA_TEST_SOURCE_REF to replay the same regression
against an earlier committed source without editing the working tree.
"""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
BUSINESS = "kernel/src/arch/aarch64/production/signed_business.rs"
CLIENT = "kernel/src/arch/aarch64/production/signed_business/file_owner/client_read.rs"


def source(path):
    revision = os.environ.get("CYXIA_TEST_SOURCE_REF")
    if revision:
        return subprocess.check_output(["git", "show", f"{revision}:{path}"], cwd=ROOT, text=True)
    return (ROOT / path).read_text()


def item(text, signature):
    start = text.index(signature)
    end = text.index("{", start) + 1
    depth = 1
    while depth:
        depth += (text[end] == "{") - (text[end] == "}")
        end += 1
    return text[start:end]


HARNESS = r'''
#![allow(dead_code, unused_imports)]
use std::cell::RefCell;
#[derive(Debug, PartialEq, Eq)] enum Error { Denied, NotReady }
struct VerifiedOfflineConfig<'a>(std::marker::PhantomData<&'a ()>);
impl VerifiedOfflineConfig<'_> { fn digest(&self) -> [u8; 32] { [1; 32] } }
type FileClientGrant = u64;
const PACKAGE: &[u8] = b"public business test bytes";
const SIGNATURE: &[u8; 64] = &[0; 64];
const LINUX_PACKAGE: &[u8] = b"public Linux test bytes";
const LINUX_SIGNATURE: &[u8; 64] = &[0; 64];
struct Sha256;
impl Sha256 { fn digest(_: &[u8]) -> [u8; 32] { [2; 32] } }
mod cyxia_kernel_core { pub mod security { pub mod startup_catalog_v0199 {
    pub struct VerifiedLinuxPackage;
    impl VerifiedLinuxPackage { pub fn digest(&self) -> [u8; 32] { [3; 32] } }
}}}
#[derive(Default)]
struct State {
    turn: usize, cost: u64, enforce_budget: bool,
    refuse_turn: Option<usize>, reject: Option<&'static str>,
    verified: Vec<(&'static str, usize)>, cpu: usize,
}
thread_local! { static STATE: RefCell<State> = RefCell::default(); }
fn with<R>(f: impl FnOnce(&mut State) -> R) -> R { STATE.with(|s| f(&mut s.borrow_mut())) }
fn prepay() -> Result<(), Error> {
    with(|s| {
        s.turn += 1;
        if s.refuse_turn == Some(s.turn) { return Err(Error::NotReady); }
        s.cost = 0;
        Ok(())
    })
}
fn verify(name: &'static str) -> Result<(), Error> {
    with(|s| {
        // Each independent signature fits the existing 8 ms turn. Three
        // consecutive checks do not; no actual CPU timing is inferred here.
        s.cost += 3_000_000;
        s.verified.push((name, s.turn));
        if (s.enforce_budget && (s.turn == 0 || s.cost > 8_000_000)) || s.reject == Some(name) {
            Err(Error::Denied)
        } else { Ok(()) }
    })
}
mod production {
    use super::*;
    mod startup_catalog {
        use super::*;
        pub(super) fn qualify_business_package(_: &VerifiedOfflineConfig<'_>, _: [u8; 32], _: &[u8; 64]) -> Result<(), Error> {
            verify("business")
        }
        pub(super) fn qualify_linux_package(_: &VerifiedOfflineConfig<'_>, _: [u8; 32], _: &[u8; 64]) -> Result<cyxia_kernel_core::security::startup_catalog_v0199::VerifiedLinuxPackage, Error> {
            verify("linux")?;
            Ok(cyxia_kernel_core::security::startup_catalog_v0199::VerifiedLinuxPackage)
        }
        pub(super) fn qualify_file_client(_: &VerifiedOfflineConfig<'_>, _: [u8; 32], _: [u8; 32]) -> Result<FileClientGrant, Error> {
            verify("client")?;
            Ok(42)
        }
    }
    mod file_owner {
        use super::*;
        pub(super) struct ApprovedPackage;
        impl ApprovedPackage { pub(super) fn image_digest(&self) -> [u8; 32] { [4; 32] } }
        pub(super) fn qualify(_: &VerifiedOfflineConfig<'_>) -> Result<ApprovedPackage, Error> {
            verify("owner")?;
            Ok(ApprovedPackage)
        }
        mod cpu { pub(super) fn registered_slot() -> Option<usize> { Some(super::with(|s| s.cpu)) } }
        pub(super) mod client_read {
            use super::*;
            use core::ptr::addr_of_mut;
            static mut GRANT: Option<FileClientGrant> = None;
            // ACTUAL_CLIENT
            pub(in super::super) fn installed() -> Option<FileClientGrant> {
                // The host harness runs serially, matching the CPU0 startup owner.
                unsafe { addr_of_mut!(GRANT).read() }
            }
            pub(in super::super) fn reset() { unsafe { addr_of_mut!(GRANT).write(None) }; }
        }
    }
    mod task_services {
        use super::*;
        pub(super) struct Grant;
        pub(super) fn qualify(_: &VerifiedOfflineConfig<'_>, _: [u8; 32]) -> Result<Grant, Error> {
            verify("tasks")?;
            Ok(Grant)
        }
    }
    // ACTUAL_APPROVED
    // ACTUAL_INSTALL
    // ACTUAL_AUTHORIZE
    fn call() -> Result<ApprovedPackage, Error> {
        let config = VerifiedOfflineConfig(std::marker::PhantomData);
        // ACTUAL_CALL
    }
    fn names() -> Vec<&'static str> {
        let mut names = vec!["business"];
        if cfg!(feature="v0303-linux-process-trial") { names.push("linux"); }
        names.extend(["owner", "client", "tasks"]);
        names
    }
    fn reset() {
        with(|s| *s = State::default());
        file_owner::client_read::reset();
    }
    #[test]
    fn independent_signatures_receive_fresh_existing_budget_turns() {
        reset();
        with(|s| s.enforce_budget = true);
        let result = call();
        assert!(result.is_ok(), "individually fitting signatures shared an exhausted turn");
        with(|s| assert_eq!(s.verified, names().into_iter().enumerate()
            .map(|(i,n)| (n,i+1)).collect::<Vec<_>>()));
    }
    #[test]
    fn qualification_does_not_publish_file_authority() {
        reset();
        let approved = call().expect("valid signatures");
        assert_eq!(file_owner::client_read::installed(), None,
            "FILE authority escaped before the startup owner settled the final turn");
        // ACTUAL_PUBLISH
        assert_eq!(file_owner::client_read::installed(), Some(42));
    }
    #[test]
    fn a_later_rejected_package_never_leaks_a_file_grant() {
        for name in names() {
            reset();
            with(|s| s.reject = Some(name));
            assert!(call().is_err(), "failed package qualified: {name}");
            assert_eq!(file_owner::client_read::installed(), None,
                "a later failure left FILE authority installed: {name}");
        }
    }
    #[test]
    fn refused_prepaid_turn_does_no_following_signature_work() {
        for turn in 1..=names().len() {
            reset();
            with(|s| s.refuse_turn = Some(turn));
            assert!(call().is_err(), "work proceeded without prepaid turn {turn}");
            with(|s| assert_eq!(s.verified.len(), turn-1));
            assert_eq!(file_owner::client_read::installed(), None);
        }
    }
    #[test]
    fn file_qualification_keeps_cpu0_ownership_check() {
        reset();
        with(|s| s.cpu = 3);
        assert!(call().is_err());
        assert_eq!(file_owner::client_read::installed(), None);
        with(|s| assert!(!s.verified.iter().any(|(name,_)| *name == "client")));
    }
}
'''


class SignedStartupPackages(unittest.TestCase):
    def test_real_authorization_and_file_publication(self):
        business, client = source(BUSINESS), source(CLIENT)
        authorize = item(business, "pub(super) fn authorize(")
        qualified = item(client, "pub(in super::super) fn qualify(")
        modern = "prepay:" in authorize
        approved_client = ""
        if "pub(in super::super) struct ApprovedClient" in client:
            start = client.index("pub(in super::super) struct ApprovedClient")
            approved_client = client[start:client.index("pub(in super::super) fn qualify(", start)]
        replacements = {
            "// ACTUAL_CLIENT": approved_client + qualified,
            "// ACTUAL_APPROVED": item(business, "pub(super) struct ApprovedPackage"),
            "// ACTUAL_INSTALL": item(business, "impl ApprovedPackage") if modern else "",
            "// ACTUAL_AUTHORIZE": authorize,
            "// ACTUAL_CALL": "authorize(&config, &mut prepay)" if modern else "prepay()?; authorize(&config)",
            "// ACTUAL_PUBLISH": "approved.install_file_client();" if modern else "let _ = approved;",
        }
        harness = HARNESS
        for marker, actual in replacements.items():
            harness = harness.replace(marker, actual)
        with tempfile.TemporaryDirectory(prefix="cyx-startup-packages-") as temporary:
            src, binary = Path(temporary)/"packages.rs", Path(temporary)/"packages"
            src.write_text(harness)
            for linux in (False, True):
                with self.subTest(linux_package=linux):
                    options = ["--cfg", 'feature="v0303-linux-process-trial"'] if linux else []
                    compiled = subprocess.run([
                        os.environ.get("RUSTC", "rustc"), "--edition=2024", "--test",
                        "--cfg", "cyxia_file_owner_package", "--cfg", "cyxia_file_read_client",
                        "--cfg", "cyxia_business_task_services", *options, str(src), "-o", str(binary),
                    ], capture_output=True, text=True, timeout=60)
                    self.assertEqual(compiled.returncode, 0, compiled.stdout+compiled.stderr)
                    ran = subprocess.run([str(binary), "--test-threads=1"],
                                         capture_output=True, text=True, timeout=30)
                    print("linux_package=", linux, ran.stdout)
                    self.assertEqual(ran.returncode, 0, ran.stdout+ran.stderr)
                    self.assertIn("5 passed; 0 failed", ran.stdout)


if __name__ == "__main__":
    unittest.main()
