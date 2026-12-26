"""Candidate V8 and process address geometry for the host layout checker.

Dimensions are checked against compiled upstream-header measurements by the
source tests. This module does integer range analysis only. The current native
owner has a small aperture and page quota, and the complete browser layout,
runtime, accounting and security contracts remain unbound.
"""
from __future__ import annotations

import hashlib
from pathlib import Path


REFERENCE_SOURCES = frozenset((
    "crates/kernel-core/src/v0302/budget/window_ledger.rs",
    "crates/prototype/src/domains/tasks/memory_cold.rs",
    "crates/prototype/src/domains/tasks/memory_cold/ram.rs",
    "kernel/src/arch/aarch64/production/role_loader.rs",
    "kernel/src/arch/aarch64/production/role_loader/retirement.rs",
    "kernel/src/arch/aarch64/production/signed_business/scheduler_domain.rs",
    "kernel/src/arch/aarch64/production/signed_business/settlement/peer.rs",
    "kernel/src/arch/aarch64/production/signed_business/task_vm/cold.rs",
    "kernel/src/arch/aarch64/production/signed_business/window_certificate.rs",
    "kernel/src/arch/aarch64/production/signed_business/window_owner.rs",
    "crates/prototype/src/domains/tasks/scheduler/owner_stop.rs",
    "crates/prototype/src/domains/tasks/compute_result_v040.rs",
    "crates/prototype/src/domains/tasks/compute_result_v040/retained_batch.rs",
    "crates/kernel-core/src/security/file_service_v4/bindings.rs",
    "crates/kernel-core/src/v0302/time_quality_v040.rs",
    "crates/arch-aarch64/src/timer.rs",
    "kernel/src/platform/virt/virtio_dma_stop.rs",
    "kernel/src/arch/aarch64/smp/cpu_inventory.rs",
    "kernel/src/arch/aarch64/production/signed_business/task_services/child_admission.rs",
    "kernel/src/arch/aarch64/production/signed_resident/activity.rs",
    "kernel/src/arch/aarch64/production/recovery/network.rs",
    "crates/prototype/src/domains/tasks/scheduler/window_admission.rs",
    "crates/contracts/src/resource/device_access.rs",
    "crates/kernel-core/src/security/file_receipt_query_v4/effect.rs",
    "crates/kernel-core/src/security/file_receipt_query_v4/checkpoint.rs",
    "crates/kernel-core/src/control_plane/d02_owner_v0199.rs",
    "crates/contracts/src/task_capacity.rs",
    "crates/kernel-core/src/control_plane/cpu0_v0199.rs",
    "crates/kernel-core/src/control_plane/d02_profile.rs",
    "crates/kernel-core/src/security/process.rs",
    "crates/kernel-core/src/security/startup_catalog_v0199/file_owner.rs",
    "crates/prototype/src/domains/tasks.rs",
    "crates/prototype/src/domains/tasks/scheduler/profile.rs",
    "crates/prototype/src/domains/tasks/spawn.rs",
    "kernel/src/arch/aarch64/production/authorized.rs",
    "kernel/src/arch/aarch64/production/service_placement.rs",
    "kernel/src/arch/aarch64/production/signed_business/pool.rs",
    "kernel/src/arch/aarch64/production/signed_business/unified_slots.rs",
    # The signed group, its creation policy and stopped execution remain
    # live across scheduler turns. Bind the implementations as well as the
    # parent modules declaring them.
    "crates/kernel-core/src/control_plane/d02_policy_origin.rs",
    "crates/kernel-core/src/control_plane/rule_profile_v2.rs",
    "crates/prototype/src/domains/tasks/scheduler/completion_supply.rs",
    "kernel/src/arch/aarch64/production/signed_business/completion_supply.rs",
    "kernel/src/arch/aarch64/production/signed_business/pool/affinity.rs",
    "kernel/src/arch/aarch64/production/signed_control/native/apply.rs",
    "kernel/src/arch/aarch64/production/signed_control/native/observation.rs",
    "kernel/src/arch/aarch64/production/signed_d02.rs",
    # Include the concrete owner state and its embedded metadata types. A
    # changed child module must invalidate the binding even when its parent's
    # module declaration and size_of expression remain byte-identical.
    "crates/kernel-core/src/security/dynamic_runtime.rs",
    "crates/posix/src/executable/paged/segmented.rs",
    "crates/posix/src/native_process/stream.rs",
    "crates/posix/src/native_process/ipc.rs",
    "crates/posix/src/native_process/epoll.rs",
    "crates/posix/src/native_process/runtime_file.rs",
    "crates/posix/src/ancillary/socket.rs",
    "crates/posix/src/spawn.rs",
    "kernel/src/arch/aarch64/scratch_blk.rs",
    "crates/driver-virtio/src/block/batched.rs",
    "crates/driver-virtio/src/lib.rs",
    "crates/driver-virtio/src/queue.rs",
    "kernel/src/platform/virt/virtio_platform.rs",
    "kernel/build/cdcf-policy.json",
    "kernel/src/arch/aarch64/production/signed_business/file_owner/execution_bridge.rs",
    "kernel/src/arch/aarch64/production/signed_business/file_owner/execution_lease.rs",
    "kernel/src/arch/aarch64/production/signed_business/task_services/dynamic_image.rs",
    "kernel/src/arch/aarch64/production/signed_business/task_services/dynamic_runtime.rs",
    "kernel/src/arch/aarch64/production/signed_business/task_services/native_runtime/ipc.rs",
    "kernel/src/arch/aarch64/production/signed_business/task_services/native_runtime/observation.rs",
    "kernel/src/arch/aarch64/production/signed_business/task_services/application_observation.rs",
    "kernel/src/arch/aarch64/production/signed_business/task_vm/runtime_image.rs",
    "kernel/src/arch/aarch64/production/signed_business/task_vm/mapping_storage.rs",
    "crates/kernel-core/src/security/dynamic_runtime/segments.rs",
    "crates/arch-aarch64/src/user.S",
    "crates/contracts/src/lib.rs",
    "crates/contracts/src/realtime.rs",
    "crates/kernel-core/Cargo.toml",
    "crates/posix/Cargo.toml",
    "crates/kernel-core/src/control_plane/pie_image_v0199/native_dynamic.rs",
    "crates/kernel-core/src/control_plane/pie_image_v0199/native_static.rs",
    "crates/kernel-core/src/security/startup_catalog_v0199/native_owner.rs",
    "crates/kernel-core/src/security/startup_catalog_v0199/native_owner/group_policy.rs",
    "crates/kernel-core/src/security/startup_catalog_v0199/linux_process.rs",
    "crates/kernel-core/src/security/linux_process.rs",
    "crates/kernel-core/src/security/syscall_binding.rs",
    "crates/prototype/src/domains/tasks/scheduler.rs",
    "crates/prototype/src/domains/tasks/scheduler/realtime.rs",
    "crates/prototype/src/domains/tasks/scheduler/observation.rs",
    "crates/prototype/src/domains/tasks/scheduler/telemetry.rs",
    "kernel/src/arch/aarch64/production/signed_business/task_services/linux_process.rs",
    "kernel/src/arch/aarch64/production/signed_business/task_services/native_owner.rs",
    "kernel/src/arch/aarch64/production/signed_business/task_services/native_runtime.rs",
    "kernel/src/arch/aarch64/production/signed_business/task_services/native_runtime/arena.rs",
    "kernel/src/arch/aarch64/production/signed_business/task_services/native_runtime/fork_retirement.rs",
    "kernel/src/arch/aarch64/production/signed_business/task_services/native_runtime/linux_fork.rs",
    "kernel/src/arch/aarch64/production/signed_business/task_services/native_runtime/vfork.rs",
    "crates/kernel-core/src/security/inheritance_matrix.rs",
    "kernel/src/arch/aarch64/production/signed_business/task_services/runtime_registry.rs",
    "kernel/src/arch/aarch64/production/signed_business/task_services/managed_roots.rs",
    "kernel/src/arch/aarch64/production/signed_business/task_services/root_provenance.rs",
    "kernel/src/arch/aarch64/production/signed_business/task_services/stop_requests.rs",
    "kernel/src/arch/aarch64/production/signed_business/task_services/group_custody.rs",
    "kernel/src/arch/aarch64/production/signed_business/task_services/parallel.rs",
    "kernel/src/arch/aarch64/production/signed_business/task_services/parallel/arena.rs",
    "kernel/src/arch/aarch64/production/signed_business/task_services/parallel/fork_retirement.rs",
    "kernel/src/arch/aarch64/production/signed_business/task_services/parallel/fork_observation.rs",
    "kernel/src/arch/aarch64/production/signed_business/task_services/parallel/child_failure.rs",
    "kernel/src/arch/aarch64/production/signed_business/task_vm/pool.rs",
    "kernel/src/arch/aarch64/production/signed_business/task_vm/fork.rs",
    "kernel/src/arch/aarch64/production/signed_business/task_vm/jit.rs",
    "crates/driver-gicv2/src/lib.rs",
    "crates/posix/src/lib.rs",
    "crates/posix/src/executable.rs",
    "crates/posix/src/process_identity.rs",
    "crates/posix/src/executable/paged.rs",
    "crates/posix/src/auxv.rs",
    "crates/posix/src/limits.rs",
    "crates/posix/src/native_process.rs",
    "crates/posix/src/open_description.rs",
    "crates/posix/src/pipe.rs",
    "crates/posix/src/signal.rs",
    "crates/posix/src/signal/vdso_image.rs",
    "crates/posix/src/signal/vdso_trampoline.rs",
    "kernel/src/arch/aarch64/production/signed_business/task_services/native_runtime/signal_restart.rs",
    "crates/posix/src/usermem.rs",
    "crates/posix/src/epoll.rs",
    "crates/posix/src/epoll/nesting.rs",
    "crates/posix/src/ancillary.rs",
    "crates/posix/src/timerfd.rs",
    "crates/posix/src/timerfd/deadlines.rs",
    "crates/posix/src/flock.rs",
    "crates/posix/src/inotify.rs",
    "crates/posix/src/inotify/queue.rs",
    "crates/posix/src/fs_security.rs",
    "crates/posix/src/credentials.rs",
    "crates/posix/src/resource_limits.rs",
    "crates/posix/src/seccomp.rs",
    "crates/ai-fs/src/lib.rs",
    "crates/arch-aarch64/src/entry.S",
    "crates/arch-aarch64/src/vectors.S",
    "crates/arch-aarch64/src/user.rs",
    "crates/kernel-core/src/control_plane/control_pool_v0199.rs",
    "crates/kernel-core/src/control_plane/plan_wire_v2.rs",
    "crates/kernel-core/src/control_plane/svc_bridge_v3.rs",
    "crates/kernel-core/src/control_plane/pie_image_v0199.rs",
    "crates/kernel-core/src/control_plane/pie_image_v0199/placement.rs",
    "crates/kernel-core/src/security/memory.rs",
    "crates/kernel-core/src/security/memory/virtual_ranges.rs",
    "crates/kernel-core/src/security/memory/table_budget.rs",
    "crates/kernel-core/src/security/memory/browser_layout.rs",
    "crates/kernel-core/src/security/memory/vm_budget.rs",
    "crates/kernel-core/src/security/memory/vm_capacity.rs",
    "crates/kernel-core/src/security/memory/process_owner.rs",
    "crates/kernel-core/src/security/memory/mapped_backing.rs",
    "crates/kernel-core/src/security/memory/transitions.rs",
    "crates/kernel-core/src/security/linux_vm.rs",
    "crates/kernel-core/src/security/startup_catalog_v0199.rs",
    "crates/kernel-core/src/security/realtime.rs",
    "crates/kernel-core/src/security/startup_catalog_v0199/profile.rs",
    "crates/kernel-core/src/frame_meta_v0199.rs",
    "crates/kernel-core/src/frame_meta_v0199/static_pages.rs",
    "crates/kernel-core/src/frame_meta_v0199/runtime_pool.rs",
    "crates/kernel-core/src/frame_meta_v0199/dma.rs",
    "kernel/Cargo.toml",
    "crates/kernel-core/src/security/network/entropy.rs",
    "kernel/src/arch/aarch64/production/net_entropy.rs",
    "kernel/src/arch/aarch64/production/signed_business/task_services/browser_profile.rs",
    "kernel/build/business_package.rs",
    "kernel/build/business_realtime.rs",
    "kernel/build/startup_catalog.rs",
    "kernel/src/arch/aarch64/production/signed_business.rs",
    "kernel/src/arch/aarch64/production/signed_business/linux_static.rs",
    "kernel/src/arch/aarch64/production/realtime_policy.rs",
    "kernel/src/arch/aarch64/production/strict_realtime.rs",
    "kernel/src/arch/aarch64/smp/realtime.rs",
    "kernel/src/arch/aarch64/production/signed_business/settlement.rs",
    "kernel/src/arch/aarch64/production/signed_business/settlement/mailbox.rs",
    "kernel/src/arch/aarch64/production/signed_business/settlement_finish.rs",
    "kernel/src/arch/aarch64/production/signed_business/native_turn.rs",
    "kernel/src/arch/aarch64/production/signed_business/realtime.rs",
    "kernel/src/arch/aarch64/production/signed_business/realtime/observation.rs",
    "kernel/src/arch/aarch64/production/startup_catalog.rs",
    "kernel/src/arch/aarch64/production/network_worker.rs",
    "kernel/src/arch/aarch64/production/signed_business/worker_observation.rs",
    "kernel/src/arch/aarch64/production/signed_business/file_worker_observation.rs",
    "kernel/src/arch/aarch64/production/signed_business/task_vm.rs",
    "kernel/src/arch/aarch64/production/signed_business/task_services.rs",
    "kernel/src/arch/aarch64/production/signed_business/task_services/owner_context.rs",
    "kernel/src/arch/aarch64/production/signed_business/task_services/tlb_requests.rs",
    "kernel/src/arch/aarch64/production/signed_business/task_vm/tables.rs",
    "kernel/src/arch/aarch64/production/signed_business/task_vm/linux.rs",
    "kernel/src/arch/aarch64/production/signed_business/task_vm/backing.rs",
    "kernel/src/arch/aarch64/production/signed_business/task_vm/protect.rs",
    "kernel/src/arch/aarch64/production/signed_business/fixed_tables.rs",
    "kernel/src/arch/aarch64/production/signed_business/file_owner.rs",
    "kernel/src/arch/aarch64/production/signed_business/file_owner/client_read.rs",
    "kernel/src/arch/aarch64/production/frames.rs",
    "kernel/src/arch/aarch64/production/frames/dense.rs",
    "kernel/src/arch/aarch64/production/signed_resident.rs",
    "kernel/src/arch/aarch64/production/signed_business/task_services/native_runtime/legacy_retirement.rs",
    "kernel/src/arch/aarch64/production/signed_business/task_services/parallel/legacy_retirement.rs",
    "kernel/src/arch/aarch64/production/signed_resident/console_turn.rs",
    "kernel/src/arch/aarch64/production/resident.rs",
    "kernel/src/arch/aarch64/production/signed_control/native.rs",
    "kernel/src/arch/aarch64/production/signed_d01.rs",
    "kernel/src/arch/aarch64/production/signed_resident/fence_observation.rs",
    "kernel/src/arch/aarch64/smp.rs",
    "kernel/src/arch/aarch64/kernel_address.rs",
    "kernel/src/arch/aarch64/table_window.rs",
    "kernel/src/arch/aarch64/window_path.rs",
    "kernel/src/arch/aarch64/window_maintenance.rs",
    "kernel/src/arch/aarch64/window_maintenance_arch.rs",
    "kernel/src/arch/aarch64/window_maintenance.S",
    "kernel/src/arch/aarch64/copy_window.rs",
    "kernel/src/arch/aarch64/mod.rs",
))


class LayoutError(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise LayoutError(message)


def uint(value, name, *, positive=False, maximum=(1 << 64) - 1):
    require(type(value) is int and int(positive) <= value <= maximum,
            "Invalid finite integer: " + name)
    return value


def validate_dimensions(value):
    keys = ("sandbox_size_bytes", "guard_each_bytes", "additional_trailing_guard_bytes",
            "alignment_bytes", "pointer_compression_cage_bytes", "pointer_shift",
            "full_reservation_bytes", "access_masks")
    require(isinstance(value, dict) and set(value) == set(keys), "Unexpected V8 dimension fields")
    for key in keys[:-1]:
        uint(value[key], key, positive=key not in ("additional_trailing_guard_bytes", "pointer_shift"))
    require(type(value["access_masks"]) is bool, "Access-mask selection must be boolean")
    size, align = value["sandbox_size_bytes"], value["alignment_bytes"]
    require(size & (size - 1) == 0 and align & (align - 1) == 0, "Size and alignment must be powers of two")
    require(value["pointer_shift"] < 64 and size == 1 << (64 - value["pointer_shift"]),
            "Sandboxed-pointer encoding differs from sandbox size")
    require(value["pointer_compression_cage_bytes"] == align and align <= size,
            "Pointer-compression cage must match the pinned cage alignment and fit inside sandbox")
    require(all(value[key] % align == 0 for key in (
        "sandbox_size_bytes", "guard_each_bytes", "additional_trailing_guard_bytes")),
        "Sandbox and guards must preserve reservation alignment")
    total = size + 2 * value["guard_each_bytes"] + value["additional_trailing_guard_bytes"]
    require(total < 1 << 64 and total == value["full_reservation_bytes"], "Full reservation formula mismatch")
    return value


def interval(value, name, limit, page):
    require(isinstance(value, list) and len(value) == 2, "Invalid range: " + name)
    start, end = value
    uint(start, name + ".start", maximum=limit)
    uint(end, name + ".end", maximum=limit)
    require(start < end and start % page == 0 and end % page == 0, "Invalid page-aligned range: " + name)
    return start, end


def browser_trial_v1():
    """Explicit fixed trial geometry, independent of the signed default grant.

    The production Rust BrowserLayout consumes these same dimensions; the host
    contract test compares every interval against the compiled Rust module.
    This does not populate the frozen BrowserProfile's UNBOUND fields.
    """
    gib = 1 << 30
    regions = (
        ("reserved-low", 0, 4), ("image-loader", 4, 32),
        ("jit-code", 32, 48), ("pointer-tables", 48, 56),
        ("reserved-alignment", 56, 64), ("v8-reservation", 64, 320),
        ("anonymous", 320, 336), ("file", 336, 352),
        ("shared-ipc", 352, 368), ("thread-stacks", 368, 384),
        ("main-stack", 384, 448), ("reserved-high", 448, 512),
    )
    return {
        "id": "CYX-BROWSER-VM-BOUNDED-TRIAL-V1", "status": "EXPERIMENTAL_BOUNDED_TRIAL",
        "user_va_bits": 39, "page_bytes": 4096,
        "regions": [{"purpose": name, "range": [start * gib, end * gib]}
                    for name, start, end in regions],
        "v8": {"reservation": [64 * gib, 320 * gib], "front_guard": [64 * gib, 128 * gib],
               "sandbox": [128 * gib, 256 * gib], "trailing_guard": [256 * gib, 320 * gib],
               "cage": [128 * gib, 132 * gib]},
    }


def evaluate_trial_layout(trial):
    """Validate a complete partition and the real V8 containment relationships."""
    require(isinstance(trial, dict), "Missing bounded browser trial")
    require(trial.get("status") == "EXPERIMENTAL_BOUNDED_TRIAL", "Trial cannot grant production readiness")
    bits = uint(trial.get("user_va_bits"), "trial.user_va_bits", positive=True, maximum=39)
    page = uint(trial.get("page_bytes"), "trial.page_bytes", positive=True)
    require(bits == 39 and page == 4096, "Trial is bound to the existing 39-bit/4KiB backend")
    limit = 1 << bits
    regions = trial.get("regions")
    expected = browser_trial_v1()
    require(isinstance(regions, list) and len(regions) == len(expected["regions"]),
            "Trial must include every bounded mapping class and reserved gap")
    end = 0
    spans = []
    for region, wanted in zip(regions, expected["regions"]):
        require(isinstance(region, dict) and region.get("purpose") == wanted["purpose"],
                "Missing, duplicate or reordered mapping ownership class")
        low, high = interval(region.get("range"), region["purpose"], limit, page)
        require(low == end, "Overlapping range or unowned gap in complete browser VA layout")
        end = high
        spans.append((low, high))
    require(end == limit, "Browser layout must cover the complete legal user range")
    v8 = trial.get("v8")
    require(isinstance(v8, dict) and set(v8) == set(expected["v8"]), "Incomplete V8 subrange inventory")
    bounds = {key: interval(value, key, limit, page) for key, value in v8.items()}
    reserve, front, sandbox, trailing, cage = (bounds[key] for key in
        ("reservation", "front_guard", "sandbox", "trailing_guard", "cage"))
    gib = 1 << 30
    require(reserve == spans[5] and reserve[1] - reserve[0] == 256 * gib,
            "The complete V8 reservation must remain 256 GiB")
    require(front[1] - front[0] == trailing[1] - trailing[0] == 64 * gib
            and sandbox[1] - sandbox[0] == 128 * gib
            and front[0] == reserve[0] and front[1] == sandbox[0]
            and sandbox[1] == trailing[0] and trailing[1] == reserve[1],
            "Full V8 guards must partition the reservation around the sandbox")
    require(cage[1] - cage[0] == 4 * gib and sandbox[0] <= cage[0] < cage[1] <= sandbox[1]
            and all(value % (4 * gib) == 0 for value in (reserve[0], sandbox[0], cage[0])),
            "Pointer cage must be aligned and contained, never counted twice")
    return {
        "id": trial.get("id"), "status": "BOUNDED_TRIAL_LAYOUT_VALID", "native_ready": False,
        "target_runtime": "NOT_RUN", "aslr": "FIXED_LAYOUT_FOR_BOUNDED_TRIAL_ONLY",
        "virtual_reservation_bytes": reserve[1] - reserve[0], "guard_each_bytes": 64 * gib,
        "pointer_cage_counted_separately": False, "covered_user_va_bytes": end,
        "budget_dimensions": ["virtual_pages", "committed_pages", "page_table_pages", "metadata_bytes"],
        "regions": regions, "v8": v8,
        "scope": "Complete trial geometry and bounded native admission; loader, mapped permissions, JIT, ASLR and full browser evidence remain separate gates.",
    }


def evaluate_capacity(value, *, hardware_pool_pages=None, actual_metadata_bytes=None):
    """Check the finite VM slice without inventing runtime supply or evidence.

    Hardware pool size and real owner storage are bound by native prepare, not
    inferred from VA width or a JSON result. This mirrors vm_capacity::bind; it
    is a configuration check and cannot allocate pages or grant native_ready.
    """
    require(isinstance(value, dict) and value.get("schema_version") == 1,
            "Unsupported VM capacity configuration")
    require(value.get("status") == "EXPERIMENTAL_BOUNDED_TRIAL"
            and value.get("native_ready") is False
            and value.get("browser_workload_capacity") == "UNBOUND",
            "VM capacity cannot grant browser runtime readiness")
    require(value.get("sandbox_profile") == "cyxiaos-arm64-small-va",
            "Capacity profile must explicitly select the existing small-VA build")
    hardware, implementation, deployment = (value.get(key) for key in
                                            ("hardware", "implementation", "deployment"))
    require(all(isinstance(item, dict) for item in (hardware, implementation, deployment)),
            "Hardware, implementation and deployment must remain separate")
    bits = uint(hardware.get("user_va_bits"), "hardware.user_va_bits", positive=True, maximum=63)
    page = uint(hardware.get("page_bytes"), "hardware.page_bytes", positive=True)
    require(bits == 39 and page == 4096, "This capacity slice requires the actual 39-bit/4KiB backend")
    dimensions = ("virtual_pages", "committed_pages", "page_table_pages", "metadata_bytes")
    slots = ("region_slots", "sparse_pages", "receipt_slots", "transition_pages",
             "backing_objects", "mapping_references")
    for name, entry in (("implementation", implementation), ("deployment", deployment)):
        vm = entry.get("vm")
        require(isinstance(vm, dict) and set(vm) == set(dimensions), "Incomplete VM dimensions: " + name)
        for key in dimensions:
            uint(vm[key], name + ".vm." + key, positive=key != "committed_pages")
            if key != "metadata_bytes":
                require(vm[key] * page < 1 << 64, "VM dimension byte conversion overflow")
        for key in slots:
            # sparse_pages was widened to u32 on 2026-12-22 (T13 option-A
            # prerequisite): a V4 entry span of 86,987 pages does not fit
            # u16::MAX. The remaining structural counters stay u16.
            uint(entry.get(key), name + "." + key, positive=True,
                 maximum=(1 << 32) - 1 if key == "sparse_pages" else 65535)
    uint(deployment.get("revision"), "deployment.revision", positive=True, maximum=(1 << 32) - 1)
    for key in dimensions:
        require(deployment["vm"][key] <= implementation["vm"][key], "Deployment exceeds build VM limit: " + key)
    for key in slots:
        require(deployment[key] <= implementation[key], "Deployment exceeds build slot limit: " + key)
    reserve = uint(deployment.get("completion_receipts"), "deployment.completion_receipts", positive=True,
                   maximum=65535)
    require(deployment["transition_pages"] <= reserve < deployment["receipt_slots"],
            "Independent completion supply is missing or consumes all ordinary capacity")
    require(deployment["transition_pages"] <= deployment["sparse_pages"],
            "Transition batch exceeds real sparse-page storage")
    require(deployment["mapping_references"] >= deployment["backing_objects"],
            "Backing objects have no bounded mapping-reference supply")
    required = uint(deployment.get("required_reservation_bytes"), "deployment.required_reservation_bytes", positive=True)
    require(required == 256 << 30, "The selected V8 build requires its entire 256 GiB guarded reservation")
    require(required <= deployment["vm"]["virtual_pages"] * page <= 1 << bits,
            "Required reservation exceeds deployment or hardware VA capacity")
    pool = hardware.get("pool_pages") if hardware_pool_pages is None else hardware_pool_pages
    actual = value.get("actual_metadata_bytes") if actual_metadata_bytes is None else actual_metadata_bytes
    unbound = []
    if pool is None:
        unbound.append("hardware.pool_pages")
    else:
        uint(pool, "hardware.pool_pages", positive=True)
        require(pool * page < 1 << 64, "Hardware pool byte conversion overflow")
        require(deployment["vm"]["committed_pages"] + deployment["vm"]["page_table_pages"] <= pool,
                "Data and page-table capacity exceed the canonical physical pool")
    if actual is None:
        unbound.append("actual_metadata_bytes")
    else:
        uint(actual, "actual_metadata_bytes", positive=True)
        require(actual <= deployment["vm"]["metadata_bytes"],
                "Actual owner and continuation storage exceed the deployment metadata budget")
    return {
        "id": value.get("id"),
        "kind": "BOUND_CAPACITY_CONFIGURATION_NOT_RUNTIME",
        "status": "BLOCKED_RUNTIME_BINDING" if unbound else "BOUNDED_CAPACITY_VALID",
        "native_ready": False, "browser_workload_capacity": "UNBOUND",
        "target_runtime": "NOT_RUN", "physical_supply_measured": False,
        "unbound": unbound, "deployment": {**deployment, "vm": dict(deployment["vm"])},
        "ordinary_receipts": deployment["receipt_slots"] - reserve,
        "completion_receipts": reserve,
        "hardware_pool_pages": pool, "actual_metadata_bytes": actual,
    }


PROCESS_CLASSES = ("v8-host", "service")

# Shared class-independent boundaries (GiB) of the complete 512 GiB partition.
_PROCESS_RANGES_GIB = (
    (0, 4), (4, 16), (16, 32), (32, 48), (48, 56), (56, 64), (64, 320),
    (320, 336), (336, 352), (352, 368), (368, 384), (384, 448), (448, 512),
)
_V8_HOST_PURPOSES = (
    "reserved", "image-loader", "libc", "jit-code", "pointer-tables", "reserved",
    "v8-reservation", "anonymous", "file", "shared-ipc", "thread-stacks",
    "main-stack", "reserved",
)
_SERVICE_PURPOSES = (
    "reserved", "image-loader", "libc", "reserved", "reserved", "reserved",
    "reserved", "anonymous", "file", "shared-ipc", "thread-stacks", "main-stack",
    "reserved",
)
RANDOMIZABLE_PURPOSES = frozenset((
    "anonymous", "file", "shared-ipc", "libc", "thread-stacks", "main-stack",
))


def process_layout_candidate(class_name):
    """Complete per-process-class layout candidate upgrading trial v1 (BA-01).

    Mirrors the production Rust ProcessLayout. Keeps the frozen 39-bit/512 GiB
    partition and trial v1 V8 constants; adds an explicit libc/dynamic-library
    class and per-class presence of the JIT/pointer-table/V8 windows. A service
    class hosts no V8 cage, which is not a sandbox downgrade of a V8 host. This
    does not populate the frozen BrowserProfile's UNBOUND fields.
    """
    require(class_name in PROCESS_CLASSES, "Unknown process class: " + str(class_name))
    gib = 1 << 30
    purposes = _V8_HOST_PURPOSES if class_name == "v8-host" else _SERVICE_PURPOSES
    regions = [{"purpose": purpose, "range": [low * gib, high * gib]}
               for purpose, (low, high) in zip(purposes, _PROCESS_RANGES_GIB)]
    return {
        "id": "CYX-BROWSER-PROCESS-LAYOUT-CANDIDATE-V1",
        "status": "EXPERIMENTAL_BOUNDED_TRIAL", "class": class_name,
        "user_va_bits": 39, "page_bytes": 4096,
        "regions": regions,
        "v8": browser_trial_v1()["v8"] if class_name == "v8-host" else None,
        "aslr": "CANDIDATE_FAIL_CLOSED",
    }


def evaluate_process_layout(candidate):
    """Validate a complete per-class partition and its V8 containment rules."""
    require(isinstance(candidate, dict), "Missing process layout candidate")
    require(candidate.get("status") == "EXPERIMENTAL_BOUNDED_TRIAL",
            "Candidate cannot grant production readiness")
    class_name = candidate.get("class")
    require(class_name in PROCESS_CLASSES, "Unknown process class")
    bits = uint(candidate.get("user_va_bits"), "candidate.user_va_bits", positive=True, maximum=39)
    page = uint(candidate.get("page_bytes"), "candidate.page_bytes", positive=True)
    require(bits == 39 and page == 4096, "Candidate is bound to the existing 39-bit/4KiB backend")
    limit = 1 << bits
    expected = process_layout_candidate(class_name)
    regions = candidate.get("regions")
    require(isinstance(regions, list) and len(regions) == len(expected["regions"]),
            "Candidate must include every mapping class and reserved gap")
    end = 0
    for region, wanted in zip(regions, expected["regions"]):
        require(isinstance(region, dict) and region.get("purpose") == wanted["purpose"],
                "Missing, duplicate or reordered mapping ownership class")
        low, high = interval(region.get("range"), region["purpose"], limit, page)
        require(low == end, "Overlapping range or unowned gap in complete process VA layout")
        end = high
    require(end == limit, "Process layout must cover the complete legal user range")
    v8 = candidate.get("v8")
    if class_name == "v8-host":
        require(isinstance(v8, dict), "V8-host class must carry the complete V8 sub-layout")
        require(v8 == browser_trial_v1()["v8"],
                "V8 geometry must equal the frozen trial v1 constants")
        require(regions[6]["range"] == v8["reservation"],
                "V8 reservation region must match the sub-layout")
    else:
        require(v8 is None, "Service class must not carry a V8 sub-layout")
    return {
        "id": candidate.get("id"), "class": class_name,
        "status": "BOUNDED_PROCESS_LAYOUT_CANDIDATE_VALID",
        "native_ready": False, "target_runtime": "NOT_RUN", "aslr": "CANDIDATE_FAIL_CLOSED",
        "covered_user_va_bytes": end,
        "virtual_reservation_bytes": (v8["reservation"][1] - v8["reservation"][0]) if v8 else 0,
        "regions": regions, "v8": v8,
        "randomizable_purposes": sorted(RANDOMIZABLE_PURPOSES),
        "scope": "Per-class geometry candidate; permissions, growth bounds, reserve/commit/release and Chromium role binding remain UNBOUND. Not a BrowserProfile grant.",
    }


def check_process_elf_mappings(class_name, mappings):
    """Check caller-supplied AArch64 ELF load biases against candidate VA windows."""
    if __package__:
        from . import elf64
        from .chromium_runtime_closure import MAX_ELF_BYTES
    else:
        import elf64
        from chromium_runtime_closure import MAX_ELF_BYTES

    candidate = process_layout_candidate(class_name)
    layout = evaluate_process_layout(candidate)
    windows = {r["purpose"]: r["range"] for r in layout["regions"]
               if r["purpose"] in ("image-loader", "libc")}
    page = candidate["page_bytes"]
    objects = []
    occupied = []
    require(mappings, "At least one ELF mapping is required")
    for purpose, bias_text, filename in mappings:
        require(purpose in windows, "ELF purpose must be image-loader or libc")
        try:
            bias = int(bias_text, 16 if bias_text.lower().startswith("0x") else 10)
        except ValueError as error:
            raise LayoutError(f"Invalid ELF load bias: {bias_text}") from error
        uint(bias, "ELF load bias")
        require(bias % page == 0, f"{filename}: load bias must be page aligned")
        path = Path(filename)
        require(path.is_file(), f"Missing regular ELF: {path}")
        with path.open("rb") as stream:
            size = stream.seek(0, 2)
            require(0 < size <= MAX_ELF_BYTES, f"{path}: ELF size is outside the bound")
            stream.seek(0)
            raw = stream.read(size + 1)
        require(len(raw) == size, f"{path}: ELF size changed while reading")
        image = elf64.decode(raw)
        require(image["machine"] == 183 and image["kind"] in (2, 3),
                f"{path}: expected AArch64 ET_EXEC or ET_DYN")
        require(image["kind"] == 3 or bias == 0, f"{path}: ET_EXEC requires zero load bias")
        low, high = windows[purpose]
        loads = []
        for segment in image["segments"]:
            if segment["type"] != 1:
                continue
            va, offset, alignment = segment["va"], segment["offset"], segment["align"]
            start = va + bias
            require(segment["mem"] > 0 and va % page == offset % page,
                    f"{path}: empty or page-incongruent PT_LOAD")
            require(alignment <= 1 or (alignment & (alignment - 1) == 0
                    and va % alignment == offset % alignment and bias % alignment == 0),
                    f"{path}: invalid PT_LOAD alignment at bias {bias:#x}")
            first = start - start % page
            end = (start + segment["mem"] + page - 1) // page * page
            require(low <= first < end <= high,
                    f"{path}: PT_LOAD [{first:#x}, {end:#x}) exceeds {purpose} [{low:#x}, {high:#x})")
            occupied.append((first, end, str(path)))
            loads.append({"range": [first, end], "file_offset": offset,
                          "file_bytes": segment["size"], "memory_bytes": segment["mem"],
                          "alignment": alignment, "elf_flags": segment["flags"]})
        require(loads, f"{path}: no PT_LOAD segments")
        objects.append({"path": str(path), "bytes": size, "sha256": hashlib.sha256(raw).hexdigest(),
                        "purpose": purpose, "bias": bias, "window": [low, high], "loads": loads,
                        "load_pages": sum((row["range"][1] - row["range"][0]) // page for row in loads)})
    occupied.sort()
    for left, right in zip(occupied, occupied[1:]):
        require(left[1] <= right[0], f"Overlapping PT_LOAD pages: {left[2]} and {right[2]}")
    return {"status": "ELF_GEOMETRY_FITS", "class": class_name, "page_bytes": page,
            "objects": objects, "native_ready": False, "runtime_execution": "NOT_RUN",
            "scope": "Geometry at the supplied load biases. Image authority and backing remain unbound."}


def check_random_candidate(candidate, purpose, base, length):
    """Check a randomized extent against its class ASLR window (geometry only)."""
    report = evaluate_process_layout(candidate)
    require(purpose in RANDOMIZABLE_PURPOSES, "Purpose is not randomizable: " + str(purpose))
    region = next((r for r in report["regions"] if r["purpose"] == purpose), None)
    require(region is not None, "Purpose absent from this process class: " + str(purpose))
    low, high = region["range"]
    page = candidate["page_bytes"]
    limit = 1 << candidate["user_va_bits"]
    uint(base, "base", maximum=limit)
    uint(length, "length", positive=True)
    end = base + length
    require(base % page == 0 and end % page == 0 and end <= limit,
            "Random candidate must be page-aligned and bounded")
    require(low <= base and end <= high, "Random candidate escapes its class ASLR window")
    return {"purpose": purpose, "range": [base, end], "window": [low, high],
            "status": "RANDOM_CANDIDATE_GEOMETRY_OK", "native_ready": False}


def aslr_policy():
    """Candidate ASLR policy constants mirrored by the compiled Rust modules.

    The host contract test asserts these match the native constants. This is a
    CANDIDATE policy, not a frozen BrowserProfile: insufficient entropy or zero
    placement freedom fails closed and never falls back to deterministic
    first_fit placement (first_fit is explicitly NOT ASLR).
    """
    return {
        "status": "CANDIDATE_FAIL_CLOSED", "max_attempts": 16,
        "min_distinct_draws": 2, "min_placement_slots": 2,
        "fallback_to_first_fit": False, "native_ready": False, "target_runtime": "NOT_RUN",
        "note": "randomized_fit / select_anonymous_region_aslr fail closed on insufficient entropy or a single-slot window.",
    }


def _evaluate_geometry(dimensions, reference):
    d = validate_dimensions(dimensions)
    require(isinstance(reference, dict), "Expected reference backend object")
    bits = uint(reference.get("user_va_bits"), "user_va_bits", positive=True, maximum=63)
    page = uint(reference.get("page_bytes"), "page_bytes", positive=True)
    require(page & (page - 1) == 0 and d["alignment_bytes"] % page == 0, "Invalid reference page size")
    limit = 1 << bits
    start, end = interval(reference.get("anonymous_placement_window"), "anonymous_placement_window", limit, page)
    windows = reference.get("excluded_windows")
    require(isinstance(windows, list) and len(windows) <= 256, "Excluded ranges must be bounded")
    free = [(start, end)]
    for window in windows:
        require(isinstance(window, dict) and isinstance(window.get("owner"), str), "Missing excluded-range owner")
        low, high = interval(window.get("range"), window["owner"], limit, page)
        next_free = []
        for left, right in free:
            if high <= left or low >= right:
                next_free.append((left, right))
            else:
                if left < low:
                    next_free.append((left, low))
                if high < right:
                    next_free.append((high, right))
        free = next_free
    align, total = d["alignment_bytes"], d["full_reservation_bytes"]
    candidates = []
    for left, right in free:
        first = (left + align - 1) // align * align
        if first + total <= right:
            last = (right - total) // align * align
            candidates.append({"first_base": first, "last_base": last, "step_bytes": align,
                               "count": (last - first) // align + 1})
    count = sum(item["count"] for item in candidates)
    first = candidates[0]["first_base"] if candidates else None
    regions = None
    if first is not None:
        sandbox = first + d["guard_each_bytes"]
        sandbox_end = sandbox + d["sandbox_size_bytes"]
        regions = {"reservation": [first, first + total], "front_guard": [first, sandbox],
                   "sandbox": [sandbox, sandbox_end],
                   "pointer_compression_cage": [sandbox, sandbox + d["pointer_compression_cage_bytes"]],
                   "trailing_guard": [sandbox_end, first + total]}
    backend = reference.get("current_backend")
    require(isinstance(backend, dict), "Missing current native backend capacity")
    for field in ("aperture_bytes", "max_reserved_pages", "max_anonymous_committed_pages",
                  "max_owned_page_set_pages", "region_slots", "receipt_slots"):
        uint(backend.get(field), field, positive=True)
    reserved = backend["max_reserved_pages"] * page
    anonymous = backend["max_anonymous_committed_pages"] * page
    owned = backend["max_owned_page_set_pages"] * page
    require(max(reserved, anonymous + owned, backend["aperture_bytes"]) < 1 << 64,
            "Backend capacity overflow")
    blockers = []
    if total > limit:
        blockers.append("RESERVATION_EXCEEDS_USER_VA")
    if count == 0:
        blockers.append("NO_ALIGNED_PLACEMENT_IN_WINDOW")
    if total > backend["aperture_bytes"]:
        blockers.append("RESERVATION_EXCEEDS_ACTIVE_APERTURE")
    if total > reserved:
        blockers.append("RESERVATION_EXCEEDS_CURRENT_VM_QUOTA")
    return {
        "kind": "BOUND_RANGE_ANALYSIS_NOT_RUNTIME", "status": "BLOCKED_NATIVE_RUNTIME",
        "native_ready": False, "target_runtime": "NOT_RUN", "physical_allocation_measured": False,
        "reference_id": reference.get("id"),
        "geometry": {
            "fits": count > 0, "user_va_bytes": limit,
            "placement_window_bytes": end - start, "full_reservation_bytes": total,
            "aligned_candidate_count": count, "first_candidate_base": first,
            "candidate_segments": candidates, "example_regions": regions,
        },
        "current_backend": {**backend, "maximum_reserved_bytes": reserved,
                            "maximum_anonymous_committed_bytes": anonymous,
                            "maximum_owned_page_set_bytes": owned,
                            "physical_scope": "Separate structural maxima; excludes page tables, metadata, image and stack. Not measured allocation."},
        "blockers": blockers,
    }


CONFIG_GAPS = ("COMPLETE_BROWSER_LAYOUT_UNBOUND", "ASLR_REQUIREMENTS_UNBOUND",
               "BROWSER_PHYSICAL_PAGE_TABLE_METADATA_BUDGETS_UNBOUND")
RUNTIME_GAPS = ("NATIVE_LINUX_VM_CONTRACT_UNBOUND", "NATIVE_PROCESS_SANDBOX_UNBOUND",
                "NATIVE_JIT_PUBLICATION_UNBOUND")


def evaluate(dimensions, reference):
    """A JSON reference alone never binds a native policy or a runtime."""
    result = _evaluate_geometry(dimensions, reference)
    result["blockers"].extend(CONFIG_GAPS + RUNTIME_GAPS)
    return result


def load_capacity(contract, document):
    if __package__:
        from . import chromium_port as port
    else:
        import chromium_port as port

    reference = document.get("bounded_vm_capacity")
    require(isinstance(reference, dict) and set(reference) == {"path", "sha256"},
            "Missing bounded VM capacity source binding")
    name = str(port.relative_path(reference.get("path")))
    value, raw = port.read_json(contract.path.parent, name)
    port.digest_value(reference.get("sha256"))
    require(hashlib.sha256(raw).hexdigest() == reference["sha256"], "VM capacity digest mismatch")
    evaluate_capacity(value)
    return value


def load_profiles(contract):
    """Read hash-bound profiles and recheck the native sources behind capacity."""
    if __package__:
        from . import chromium_port as port
    else:
        import chromium_port as port

    ref = contract.lock.get("sandbox_profiles", {})
    require(isinstance(ref, dict), "Sandbox profile reference must be an object")
    name = str(port.relative_path(ref.get("path")))
    document, raw = port.read_json(contract.path.parent, name)
    port.digest_value(ref.get("sha256"))
    require(hashlib.sha256(raw).hexdigest() == ref["sha256"], "Sandbox profile digest mismatch")
    require(document.get("schema_version") == 1, "Unsupported sandbox profile schema")
    require(document.get("v8_commit") == contract.lock["v8"]["commit"], "Profile V8 commit differs from source lock")
    require(document.get("status") == "EXPERIMENTAL_SOURCE_CONFIGURATION", "Profile must remain experimental")
    profiles = document.get("profiles")
    require(isinstance(profiles, dict) and 1 <= len(profiles) <= 16, "Expected bounded profile set")
    for name, profile in profiles.items():
        require(isinstance(name, str) and isinstance(profile, dict), "Invalid profile entry")
        validate_dimensions(profile.get("dimensions"))
        args = profile.get("gn_args")
        require(isinstance(args, dict) and set(args) == {"v8_cyxiaos_small_va_sandbox"}
                and type(args["v8_cyxiaos_small_va_sandbox"]) is bool, "Unexpected profile GN selection")
    reference = document.get("reference_backend")
    require(isinstance(reference, dict), "Reference backend is missing")
    evidence = reference.get("source_evidence")
    # Bound the list to the compiled-in source contract. A fixed numeric cap
    # must not prevent binding a newly split implementation child.
    require(isinstance(evidence, list) and 1 <= len(evidence) <= len(REFERENCE_SOURCES),
            "Reference source evidence is missing or exceeds the exact source contract")
    require(all(isinstance(item, dict) and isinstance(item.get("path"), str) for item in evidence),
            "Invalid reference source entry")
    require(len(evidence) == len(REFERENCE_SOURCES)
            and {item["path"] for item in evidence} == REFERENCE_SOURCES,
            "Reference evidence must cover the exact native VA, placement, grants, budgets, trial feature, VM/fork metadata, TLS/dynamic qualification, Group custody, runtime/stop/JIT owners, FILE authorization, paged ELF/auxv, POSIX metadata and entry/window integration")
    for item in evidence:
        port.digest_value(item.get("sha256"))
        source = port.checked_file(port.ROOT, item.get("path"))
        require(hashlib.sha256(source).hexdigest() == item["sha256"], "Native reference changed: " + item["path"])
    for profile in profiles.values():
        evaluate(profile["dimensions"], reference)
    load_capacity(contract, document)
    return document


def report(contract, profile_name, *, browser_kernel=None, browser_fixture=None,
           browser_capture=None, browser_package=None, closure_sha256=None):
    document = load_profiles(contract)
    require(isinstance(profile_name, str), "Sandbox profile selector must be a string")
    require(profile_name in document["profiles"], "Unknown sandbox profile: " + profile_name)
    profile = document["profiles"][profile_name]
    if browser_kernel is None:
        require(all(v is None for v in (browser_fixture, browser_capture, browser_package, closure_sha256)),
                "A browser capture or package requires --browser-kernel")
        result = evaluate(profile["dimensions"], document["reference_backend"])
        result["aslr_policy"] = aslr_policy()
    else:
        if __package__:
            from . import chromium_browser_profile as linked
        else:
            import chromium_browser_profile as linked
        require(profile_name == linked.SMALL and profile["gn_args"]["v8_cyxiaos_small_va_sandbox"],
                "The linked browser kernel requires the small-VA sandbox")
        result = linked.analyze(profile["dimensions"], browser_kernel, browser_fixture,
                                browser_capture, browser_package, closure_sha256)
    result.update(sandbox_profile=profile_name, profile_status=document["status"],
                  profiles_sha256=contract.lock["sandbox_profiles"]["sha256"],
                  source_inventory_sha256=contract.inventory_sha256,
                  v8_commit=contract.lock["v8"]["commit"], dimensions=profile["dimensions"],
                  gn_args=profile["gn_args"], native_sources_verified=True,
                  dimensions_evidence="PROFILE_VALUES_REQUIRE_MATCHING_COMPILED_HEADER_EVIDENCE",
                  dimensions_compiled_in_this_run=False)
    result["bounded_trial_layout"] = evaluate_trial_layout(browser_trial_v1())
    result["bounded_vm_capacity"] = evaluate_capacity(load_capacity(contract, document))
    # Additive CANDIDATE geometry; the BLOCKED_NATIVE_RUNTIME status, blockers
    # and native_ready/target_runtime fields above are unchanged.
    result["process_layout_candidates"] = {
        name: evaluate_process_layout(process_layout_candidate(name)) for name in PROCESS_CLASSES
    }
    return result
