from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[2]


class NativeTaskCredit(unittest.TestCase):
    def test_builtin_workers_do_not_run_on_tail_credit_below_one_full_turn(self):
        source = (ROOT / "kernel/src/runtime/tasks/domain_tasks.rs").read_text()

        self.assertIn("const BUILTIN_MIN_GRANT_NS: u64 = 10_000_000;", source)
        self.assertIn("if d.thread == builtin(slot)", source)
        self.assertIn("BUILTIN_MIN_GRANT_NS", source[source.index("let safety ="):])
        self.assertIn("pub fn builtin_selected", source)

    def test_cpu0_service_owners_have_separate_credits_and_single_writer_detail(self):
        source = (ROOT / "kernel/src/runtime/services/domain_services.rs").read_text()

        self.assertIn("static DOMAIN_SERVICE_DETAIL: ServiceDetail", source)
        self.assertIn("size_of::<ServiceDetail>() == 128", source)
        service = source[source.index("pub fn service(now:"):source.index("mod target_projection")]
        self.assertGreaterEqual(service.count("progress();"), 2)
        self.assertIn("crate::domain_platform::poll(now)?;", service)
        self.assertIn("service_detail(6);\n    // with() has released", service)

    def test_batched_rx_custody_transitions_are_independently_settleable(self):
        from test_network_piece_trace import NetworkPieceTrace

        NetworkPieceTrace(
            "test_real_driver_reports_fixed_rx_and_queue_stages_without_new_checkpoints"
        ).debug()
        transport = (ROOT / "crates/net-transport/src/device.rs").read_text()
        self.assertIn("receive_frame_with_checkpoint", transport)
        self.assertIn("receive_with_checkpoint(&mut self.rx.bytes, checkpoint)", transport)

    def test_native_tcp_ingress_and_handshake_have_separate_bounded_credits(self):
        tcp = (ROOT / "crates/net-transport/src/tcp.rs").read_text()
        tls = (ROOT / "crates/net-transport/src/tls.rs").read_text()

        self.assertIn("pub const IDLE_TIMEOUT_SECS: u64 = 60;", tcp)
        ingress = tcp[tcp.index("let queued = before.send_queue();"):
                      tcp.index("// A hardware multichain port")]
        self.assertLess(ingress.index("checkpoint();"),ingress.index("Stage::TcpIngress"))
        self.assertLess(ingress.index("Stage::TcpIngress"),ingress.index("let ingress = self"))
        self.assertIn("poll_ingress_single(now, &mut self.device, &mut self.sockets);\n        checkpoint();", ingress)
        self.assertIn("pub const HANDSHAKE_TIMEOUT_MS: u64 = 3_000;", tls)
        self.assertIn("HANDSHAKE_TIMEOUT_MS < IDLE_TIMEOUT_SECS * 1000", tls)
        self.assertIn("checked_add(HANDSHAKE_TIMEOUT_MS)", tls)

    def test_immutable_root_entry_uses_a_distinct_asid_and_restores_user_context(self):
        arch = (ROOT / "crates/arch-aarch64/src/user.rs").read_text()
        assembly = (ROOT / "crates/arch-aarch64/src/user.S").read_text()

        self.assertIn("pub unsafe fn enter_immutable", arch)
        self.assertIn("u64::from(asid) << 48", arch)
        self.assertIn("true, false", arch)
        self.assertIn("str x2, [sp, #136]", assembly)
        self.assertIn("ldr x11, [sp, #136]", assembly)
        self.assertIn("cbz x11, .Luser_low_walks_revoked", assembly)

    def test_cpu0_service_pumps_publish_stopped_snapshot_boundaries(self):
        execution = (ROOT / "kernel/src/runtime/tasks/domain_tasks/execution.rs").read_text()
        start = execution.index("pub fn service(_now:")
        end = execution.index("fn lifecycle_piece", start)
        service = execution[start:end]

        for stage in range(70, 75):
            self.assertIn(f"diagnostic_service_stage({stage});", service)
        helper = execution[execution.index("fn diagnostic_service_stage") : start]
        self.assertIn("DOMAIN_TASK_EVIDENCE.words[9].store(stage", helper)
        self.assertIn("DOMAIN_TASK_EVIDENCE.words[10]", helper)
        self.assertIn("CREDIT_KIND[0].load", helper)
        self.assertIn("DOMAIN_TASK_EVIDENCE.words[11]", helper)
        self.assertIn("COMPLETE_READY[0].load", helper)
        self.assertLess(service.index("diagnostic_service_stage(70);"),
                        service.index("service_segment(||"))
        self.assertLess(service.index("diagnostic_service_stage(71);"),
                        service.index("service_file(progress);"))
        self.assertLess(service.index("diagnostic_service_stage(72);"),
                        service.index("crate::learning_workload::service_io(progress);"))
        self.assertLess(service.index("diagnostic_service_stage(73);"),
                        service.index("crate::learning_replay::service_io(progress);"))

    def test_storage_profile_records_unsettled_cpu0_credit_error(self):
        source = (ROOT / "kernel/src/runtime/tasks/domain_tasks.rs").read_text()
        start = source.index("fn complete_locked")
        end = source.index("pub fn complete_builtin", start)
        completion = source[start:end]

        self.assertIn("storage_fault_capture::PROFILE", completion)
        self.assertIn("DOMAIN_TASK_EVIDENCE.words[12]", completion)
        self.assertIn("error as u64 + 1", completion)
        self.assertIn("DOMAIN_TASK_EVIDENCE.words[13]", completion)
        self.assertIn("DOMAIN_TASK_EVIDENCE.words[14]", completion)
        self.assertIn("DOMAIN_TASK_EVIDENCE.words[15]", completion)
        self.assertIn("active.dispatch.started_ns", completion)

    def test_a10_consumption_snapshot_retries_transient_task_lock_before_effect(self):
        capture = (ROOT / "kernel/src/diagnostics/storage_fault_capture.rs").read_text()
        file_abi = (ROOT / "kernel/src/runtime/files/domain_file_abi.rs").read_text()

        self.assertIn("pub fn entered(owner: ObjectKey, frame: &[u8; 640]) -> Result<(), Error>",
                      capture)
        self.assertIn("Err(Error::Busy) => return Err(Error::Busy)", capture)
        self.assertIn("authorize(owner, &input).is_ok()", file_abi)
        self.assertIn("storage_fault_capture::entered(owner, &input.bytes)", file_abi)
        self.assertIn("context.regs[0] = (-11i64) as u64", file_abi)
        self.assertLess(file_abi.index("storage_fault_capture::entered(owner, &input.bytes)"),
                        file_abi.index("let result = (||"))

    def test_a10_delivery_retains_operation_completion_io_snapshot(self):
        capture = (ROOT / "kernel/src/diagnostics/storage_fault_capture.rs").read_text()
        file_abi = (ROOT / "kernel/src/runtime/files/domain_file_abi.rs").read_text()

        self.assertIn("pub fn snapshot() -> Option<[u64; 4]>", capture)
        self.assertIn("io: [u64; 4]", capture)
        self.assertIn("capture_io: Option<[u64; 4]>", file_abi)
        snapshot = "crate::storage_fault_capture::snapshot()"
        self.assertIn(snapshot, file_abi)
        self.assertLess(file_abi.index(snapshot),
                        file_abi.index("*core::ptr::addr_of_mut!(PENDING) = Some(Delivery"))
        self.assertIn("pending.capture_io", file_abi)

    def test_a10_cache_client_uses_its_source_bound_private_page_quota(self):
        execution = (ROOT / "kernel/src/runtime/tasks/domain_tasks/execution.rs").read_text()

        self.assertIn("a10_budget::client_memory_pages", execution)
        self.assertNotIn("register_owner(key, if client || local { 16 }", execution)


if __name__ == "__main__":
    unittest.main()
