#!/usr/bin/env bash
set -euo pipefail
PYTHONPATH=tools:tests/host:. python3 -B -m unittest \
  tools.test_v0303_ci_efficiency tools.test_v0303_verified_head tools.test_v0303_pr_queue \
  tools.test_os_signal_restart tools.test_os_x86 tools.test_verify_v0302_x86 tools.test_verify_v020_resident \
  tools.test_verify_v0302_control_attachment \
  tools.test_v0199_local_link_graph tools.test_v19_native_security_source \
  tools.test_boot_disk_consumers test_prototype_entrypoints test_prototype_validation_lanes \
  tools.test_verify_v0302_design_custody tools.test_reconcile_v0302_proof_review \
  tools.test_verify_v0302_test_registry_candidate tools.test_summarize_control_plane_runtime \
  test_pair_probe_payload test_cosmic_patch_serialization test_cosmic_interaction_deadline
