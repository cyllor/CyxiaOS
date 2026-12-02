//! Independent structural scan of the sixteen snapshot request pages.
use super::{
    BLOCK, ENVELOPE_BYTES, SNAPSHOT_SLOTS, Super, SysObj, ValidationError, block, crc32c, u16at,
    u32at, u64at,
};
use sha2::{Digest, Sha256};

const RECORD: usize = 512;
const RECORDS: usize = 64;
const WATERMARK: usize = 128;
const CLIENTS: usize = 16;
const LAYOUT: [u16; 8] = [1, 128, 512, 64, 16, 48, 8, 8];
const REQUEST_VERSION: u16 = 4;
const CREATE: u16 = 0x20;
const EXTEND: u16 = 0x21;
const DELETE_EXPIRED: u16 = 0x22;
const RESTORE: u16 = 0x23;
const FREEZE_SET: u16 = 0x27;
const FREEZE_CLEAR: u16 = 0x28;
const OPEN_WRITES: u16 = 0x29;

fn zero(bytes: &[u8]) -> bool {
    bytes.iter().all(|&b| b == 0)
}

pub(super) fn check(image: &[u8], object: &SysObj, sb: &Super) -> Result<bool, ValidationError> {
    let header = block(image, object.first_block);
    let pages = &image[(object.first_block as usize + 1) * BLOCK
        ..(object.first_block + object.count) as usize * BLOCK];
    if zero(&header[ENVELOPE_BYTES..]) {
        return if zero(pages) {
            Ok(false)
        } else {
            Err(ValidationError::SnapshotPayload)
        };
    }
    let mark_end = 512 + CLIENTS * WATERMARK;
    if LAYOUT
        .iter()
        .enumerate()
        .any(|(i, &v)| u16at(header, ENVELOPE_BYTES + i * 2) != v)
        || !zero(&header[ENVELOPE_BYTES + LAYOUT.len() * 2..512])
        || !zero(&header[mark_end..])
        || !zero(&pages[RECORDS * RECORD..])
    {
        return Err(ValidationError::SnapshotPayload);
    }

    let mut marks = [(0, 0); CLIENTS];
    for (slot, row) in header[512..mark_end].chunks_exact(WATERMARK).enumerate() {
        let generation = u64at(row, 16);
        let sequence = u64at(row, 24);
        if u32at(row, 0) != 0x4359_574d
            || u16at(row, 4) != 1
            || usize::from(u16at(row, 6)) != WATERMARK
            || u32at(row, 8) != slot as u32
            || !zero(&row[12..16])
            || !zero(&row[32..124])
            || crc32c(row, 124) != u32at(row, 124)
            || (generation == 0 && sequence != 0)
        {
            return Err(ValidationError::SnapshotPayload);
        }
        marks[slot] = (generation, sequence);
    }

    let mut seen = [(0, 0); RECORDS];
    for (index, row) in pages[..RECORDS * RECORD].chunks_exact(RECORD).enumerate() {
        if zero(row) {
            continue;
        }
        let client = u32at(row, 32);
        let generation = u64at(row, 36);
        let sequence = u64at(row, 44);
        let partition = match client {
            0..=13 => 0..48,
            14 => 48..56,
            15 => 56..64,
            _ => return Err(ValidationError::SnapshotPayload),
        };
        let (grant_generation, high_water) = marks[client as usize];
        if !partition.contains(&index)
            || row[16..32] != sb.fs_uuid
            || generation == 0
            || generation != grant_generation
            || sequence == 0
            || sequence > high_water
            || seen[..index].contains(&(client, sequence))
        {
            return Err(ValidationError::SnapshotPayload);
        }
        check_record(row, sb)?;
        seen[index] = (client, sequence);
    }
    Ok(seen.iter().any(|&(_, sequence)| sequence != 0))
}

fn check_record(row: &[u8], sb: &Super) -> Result<(), ValidationError> {
    let state = u32at(row, 8);
    let terminal = matches!(state, 2..=4);
    let operation = u16at(row, 12);
    let epoch = u64at(row, 160);
    let lsn = u64at(row, 348);
    let size = u32at(row, 216) as usize;
    let result = u32at(row, 176) as i32;
    let old_view = u64at(row, 128);
    let mode = u32at(row, 180);
    let snapshot = &row[88..128];
    if u32at(row, 0) != 0x4359_4652
        || u16at(row, 4) != 1
        || usize::from(u16at(row, 6)) != RECORD
        || !(1..=5).contains(&state)
        || !matches!(operation, CREATE..=RESTORE | FREEZE_SET..=OPEN_WRITES)
        || !zero(&row[14..16])
        || zero(&row[52..84])
        || !zero(&row[84..88])
        || size > 128
        || !zero(&row[220 + size..348])
        || !zero(&row[356..508])
        || crc32c(row, 508) != u32at(row, 508)
        || epoch > sb.log_epoch
        || lsn > sb.checkpoint_lsn
        || terminal != (lsn != 0)
        || (epoch == 0) != (u64at(row, 168) == 0)
        || (terminal && epoch == 0)
        || row[144..160] != if epoch == 0 { [0; 16] } else { sb.fs_uuid }
        || (state == 1 && epoch != 0)
        || (state <= 2 && result != 0)
        || (state >= 3 && result >= 0)
        || (old_view != 0) != matches!(operation, CREATE | RESTORE | OPEN_WRITES)
        || if operation == RESTORE {
            !matches!(mode, 1 | 2)
        } else {
            mode != 0
        }
    {
        return Err(ValidationError::SnapshotPayload);
    }
    if !zero(snapshot)
        && (snapshot[..16] != sb.fs_uuid
            || u64at(snapshot, 16) == 0
            || u32at(snapshot, 24) >= SNAPSHOT_SLOTS
            || !zero(&snapshot[28..32])
            || u64at(snapshot, 32) == 0)
    {
        return Err(ValidationError::SnapshotPayload);
    }

    let payload = &row[220..220 + size];
    if terminal {
        if state == 2 {
            if !success_consistent(row, operation, payload) {
                return Err(ValidationError::SnapshotPayload);
            }
        } else if size != 0 || u64at(row, 136) != 0 {
            return Err(ValidationError::SnapshotPayload);
        }
        // The stored result hash covers the canonical row with the hash and CRC zeroed.
        let mut hash = Sha256::new();
        hash.update(&row[..184]);
        hash.update([0; 32]);
        hash.update(&row[216..508]);
        hash.update([0; 4]);
        if hash.finalize()[..] != row[184..216] {
            return Err(ValidationError::SnapshotPayload);
        }
    } else {
        if !zero(&row[184..216])
            || u64at(row, 136) != 0
            || !request_consistent(row, operation, payload)
        {
            return Err(ValidationError::SnapshotPayload);
        }
        // Pending and UNKNOWN still carry their original request. Hash its
        // canonical LE fields directly from the bounded on-disk row.
        let mut hash = Sha256::new();
        hash.update(b"CYXIA-SNAP-REQ-V1");
        hash.update(REQUEST_VERSION.to_le_bytes());
        hash.update(&row[12..14]);
        hash.update(&row[16..52]);
        hash.update(&row[128..136]);
        hash.update(&row[216..220]);
        hash.update(payload);
        if hash.finalize()[..] != row[52..84] {
            return Err(ValidationError::SnapshotPayload);
        }
    }
    Ok(())
}

fn request_consistent(row: &[u8], operation: u16, body: &[u8]) -> bool {
    let length = match operation {
        CREATE | FREEZE_SET => 16,
        EXTEND | RESTORE | OPEN_WRITES => 48,
        DELETE_EXPIRED => 40,
        FREEZE_CLEAR => 8,
        _ => return false,
    };
    if body.len() != length {
        return false;
    }
    let snapshot = &row[88..128];
    if matches!(operation, EXTEND..=RESTORE) {
        if zero(snapshot) || snapshot != &body[..40] {
            return false;
        }
    } else if !zero(snapshot) {
        return false;
    }

    match operation {
        CREATE => u64at(body, 0) != 0 && matches!(u32at(body, 8), 1 | 2) && u32at(body, 12) == 1,
        EXTEND => u64at(body, 40) != 0,
        RESTORE => body[40..44] == row[180..184] && zero(&body[44..]),
        FREEZE_SET => u64at(body, 0) != 0 && zero(&body[12..]),
        FREEZE_CLEAR => u64at(body, 0) != 0,
        OPEN_WRITES => {
            u64at(body, 0) != 0
                && body[8..24] == row[16..32]
                && u32at(body, 24) < CLIENTS as u32
                && u64at(body, 28) != 0
                && u64at(body, 36) != 0
                && body[8..44] != row[16..52]
                && zero(&body[44..])
        }
        DELETE_EXPIRED => true,
        _ => false,
    }
}

fn success_consistent(row: &[u8], operation: u16, body: &[u8]) -> bool {
    let length = match operation {
        CREATE => 72,
        EXTEND => 64,
        DELETE_EXPIRED => 56,
        RESTORE => 96,
        FREEZE_SET..=OPEN_WRITES => 16,
        _ => return false,
    };
    if body.len() != length {
        return false;
    }
    let old_view = u64at(row, 128);
    let new_view = u64at(row, 136);
    let snapshot = &row[88..128];
    if matches!(operation, FREEZE_SET..=OPEN_WRITES) {
        let cleanup = u32at(body, 8);
        let writes_closed = u32at(body, 12);
        return zero(snapshot)
            && u64at(body, 0) != 0
            && old_view == new_view
            && match operation {
                FREEZE_SET => cleanup == 1 && writes_closed == 1,
                FREEZE_CLEAR => cleanup == 0 && writes_closed <= 1,
                OPEN_WRITES => cleanup <= 1 && writes_closed == 0,
                _ => false,
            };
    }
    if zero(snapshot) || snapshot != &body[..40] {
        return false;
    }
    let first = u64at(body, 40);
    let commit_lsn = u64at(row, 348);
    match operation {
        CREATE => {
            first == old_view
                && old_view == new_view
                && u64at(body, 48) < commit_lsn
                && u64at(body, 64) > u64at(body, 56)
        }
        EXTEND => {
            new_view == 0
                && first != 0
                && u64at(body, 48) > first
                && u64at(body, 48) > u64at(body, 56)
        }
        DELETE_EXPIRED => {
            new_view == 0 && first == commit_lsn && u32at(body, 48) == 1 && zero(&body[52..])
        }
        RESTORE => {
            first == old_view
                && old_view.checked_add(1) == Some(new_view)
                && u64at(body, 48) == new_view
                && body[56..88] == row[144..176]
                && u32at(body, 88) == 1
                && zero(&body[92..])
        }
        _ => false,
    }
}
