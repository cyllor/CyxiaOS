//! Host-only candidate regression for the restore gate (not native media proof).
use cyxia_kernel_core::{
    control_plane::Identity,
    security::{
        Error,
        file_index_v0199::{
            BLOCK_BYTES, CRC_OFFSET, GROUP_COUNT, INDEX_HEADER, INDEX_MAGIC, INDEX_VERSION,
            SECURITY_HEADER, SECURITY_MAGIC, SECURITY_VERSION,
        },
        file_media_unified_v1::SNAPSHOT_SLOTS,
        file_media_v0199::crc32c_zeroed,
        snapshot_restore_gate::{
            Commit, Phase, Recovered, RestoreGate, RestoreKey, SnapshotKey, View,
        },
    },
};

fn finalize_crc(b: &mut [u8; BLOCK_BYTES], at: usize) {
    let crc = crc32c_zeroed(b, at).unwrap();
    b[at..at + 4].copy_from_slice(&crc.to_le_bytes());
}
fn index() -> [u8; BLOCK_BYTES] {
    let mut b = [0u8; BLOCK_BYTES];
    b[0..4].copy_from_slice(&INDEX_MAGIC.to_le_bytes());
    b[4..6].copy_from_slice(&INDEX_VERSION.to_le_bytes());
    b[6..8].copy_from_slice(&(INDEX_HEADER as u16).to_le_bytes());
    b[8..24].copy_from_slice(&[1; 16]);
    b[32..40].copy_from_slice(&1u64.to_le_bytes());
    for i in 0..GROUP_COUNT {
        let at = INDEX_HEADER + i * 24 + 16;
        b[at..at + 8].copy_from_slice(&(i as u64 + 1).to_le_bytes());
    }
    finalize_crc(&mut b, CRC_OFFSET);
    b
}
fn security() -> [u8; BLOCK_BYTES] {
    let mut b = [0u8; BLOCK_BYTES];
    b[0..4].copy_from_slice(&SECURITY_MAGIC.to_le_bytes());
    b[4..6].copy_from_slice(&SECURITY_VERSION.to_le_bytes());
    b[6..8].copy_from_slice(&(SECURITY_HEADER as u16).to_le_bytes());
    b[8..24].copy_from_slice(&[1; 16]);
    b[24..32].copy_from_slice(&1u64.to_le_bytes());
    b[80..88].copy_from_slice(&1u64.to_le_bytes());
    b[88..120].copy_from_slice(&[2u8; 32]);
    finalize_crc(&mut b, 72);
    b
}

const RECOVERY: Identity = Identity {
    id: 4,
    generation: 2,
};
const REOPEN: Identity = Identity {
    id: 11,
    generation: 3,
};
const VIEW: View = View {
    fs_uuid: [1; 16],
    live_epoch: 3,
    protection_generation: 5,
    root_hash: [6; 32],
    retention_watermark: 9,
};
const KEY: RestoreKey = RestoreKey {
    principal: Identity {
        id: 9,
        generation: 1,
    },
    request_seq: 7,
};
fn snapshot(slot: u16) -> SnapshotKey {
    SnapshotKey {
        fs_uuid: VIEW.fs_uuid,
        snapshot_id: 4,
        slot,
        generation: 1,
        root_hash: [8; 32],
    }
}
fn frozen() -> RestoreGate {
    RestoreGate::from_frozen(VIEW, RECOVERY, REOPEN, |_| Ok(())).unwrap()
}
#[test]
fn restore_prepare_rejects_out_of_range_snapshot_before_durable_callback() {
    for slot in [SNAPSHOT_SLOTS as u16, u16::MAX] {
        let mut gate = frozen();
        let mut invoked = false;
        let result = gate.prepare(
            RECOVERY,
            KEY,
            snapshot(slot),
            [7; 32],
            &index(),
            &security(),
            |_| {
                invoked = true;
                Ok(())
            },
        );
        assert!(
            !invoked,
            "invalid snapshot reached persistent prepare callback: {slot}"
        );
        assert_eq!(result, Err(Error::Invalid));
        assert_eq!(gate.phase(), Phase::Frozen);
        assert!(!gate.may_write(VIEW.live_epoch, VIEW.protection_generation));
    }
}
#[test]
fn restore_restart_rejects_out_of_range_snapshot_in_all_retained_phases() {
    let p = frozen()
        .prepare(
            RECOVERY,
            KEY,
            snapshot(0),
            [7; 32],
            &index(),
            &security(),
            |_| Ok(()),
        )
        .unwrap();
    let bad = cyxia_kernel_core::security::snapshot_restore_gate::Prepared {
        snapshot: snapshot(SNAPSHOT_SLOTS as u16),
        ..p
    };
    let restored = View {
        live_epoch: p.next_live_epoch,
        root_hash: bad.snapshot.root_hash,
        ..VIEW
    };
    let commit = Commit {
        key: KEY,
        txid: 1,
        log_epoch: 1,
        commit_lsn: 3,
        view: restored,
        request_hash: [7; 32],
    };
    for (view, state) in [
        (VIEW, Recovered::PreparingUnknown(bad)),
        (VIEW, Recovered::PreparedNotSubmitted(bad)),
        (VIEW, Recovered::CommitUnknown(bad)),
        (restored, Recovered::RestoredFrozen(bad, commit)),
        (restored, Recovered::ReopeningUnknown(bad, commit)),
        (
            restored,
            Recovered::ReopeningNextProtectionUnknown(bad, commit),
        ),
    ] {
        let mut invoked = false;
        let result = RestoreGate::recover_frozen(
            view,
            RECOVERY,
            REOPEN,
            state,
            &index(),
            &security(),
            |_, _| {
                invoked = true;
                Ok(())
            },
        );
        assert!(
            !invoked,
            "invalid retained key reached history callback: {state:?}"
        );
        assert!(matches!(result, Err(Error::Conflict)));
    }
}
#[test]
fn restore_valid_slot_boundaries_keep_unknown_and_require_independent_open() {
    for slot in [0, SNAPSHOT_SLOTS as u16 - 1] {
        let mut gate = frozen();
        let idx = index();
        let sec = security();
        let p = gate
            .prepare(RECOVERY, KEY, snapshot(slot), [7; 32], &idx, &sec, |_| {
                Ok(())
            })
            .unwrap();
        assert_eq!(
            gate.submit(RECOVERY, p, || Err(Error::Unknown)),
            Err(Error::Unknown)
        );
        assert_eq!(
            gate.submit(RECOVERY, p, || panic!("must not reissue")),
            Err(Error::Busy)
        );
        assert!(!gate.may_write(VIEW.live_epoch, VIEW.protection_generation));
        let restored = View {
            live_epoch: p.next_live_epoch,
            root_hash: p.snapshot.root_hash,
            ..VIEW
        };
        let commit = Commit {
            key: KEY,
            txid: 1,
            log_epoch: 1,
            commit_lsn: 3,
            view: restored,
            request_hash: [7; 32],
        };
        assert_eq!(
            gate.confirm(RECOVERY, p, commit, &idx, &sec, &idx, &sec, |_, _| Ok(())),
            Ok(restored)
        );
        assert!(!gate.may_write(restored.live_epoch, restored.protection_generation));
        assert_eq!(
            gate.reopen_next_protection(RECOVERY, restored, |_, _| panic!()),
            Err(Error::Unauthorized)
        );
        assert_eq!(
            gate.reopen_next_protection(REOPEN, restored, |_, _| Err(Error::Unknown)),
            Err(Error::Unknown)
        );
        assert_eq!(
            gate.reconcile_reopen(REOPEN, restored, |_, _| panic!()),
            Err(Error::Stale)
        );
        assert_eq!(
            gate.reconcile_reopen_next_protection(REOPEN, restored, |_, _| Ok(())),
            Ok(())
        );
        assert!(!gate.may_write(VIEW.live_epoch, VIEW.protection_generation + 1));
        assert!(!gate.may_write(restored.live_epoch, restored.protection_generation));
        assert!(gate.may_write(restored.live_epoch, restored.protection_generation + 1));
    }
}
