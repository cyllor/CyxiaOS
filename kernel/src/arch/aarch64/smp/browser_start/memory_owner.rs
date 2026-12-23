//! Decoder for the same native_owner_protocol.h used by the content processes.
//! Consume the sequence only on submission to the registered EL0 root.
use super::{MAGIC, Registration};

#[derive(Clone, Copy, Debug)]
pub(in super::super) struct Request {
    pub(in super::super) op: u64,
    pub(in super::super) seq: u64,
    pub(in super::super) session: u64,
    pub(in super::super) ticket: [u64; 3],
    pub(in super::super) address: u64,
    pub(in super::super) length: u64,
    pub(in super::super) action: u64,
    pub(in super::super) permission: u64,
    pub(in super::super) alignment: u64,
    pub(in super::super) flags: u64,
}

impl Registration {
    pub(in super::super) fn memory(
        &mut self,
        root: u64,
        bytes: &[u8; 4096],
    ) -> Result<Request, i64> {
        let at = |n: usize| u64::from_le_bytes(bytes[8 * n..8 * n + 8].try_into().unwrap());
        if !self.alive(root)
            || !self.entered
            || at(0) != MAGIC
            || at(1) != 1
            || !(4..=10).contains(&at(2))
            || !self.sequence.fresh(at(3))
            || bytes[32..104] != self.identity
            || bytes[104..128] != [0; 24]
            || at(21) != 0
            || bytes[232..].iter().any(|&b| b != 0)
        {
            return Err(-13);
        }
        let q = Request {
            op: at(2),
            seq: at(3),
            session: at(6),
            ticket: [at(16), at(17), at(18)],
            address: at(19),
            length: at(20),
            action: at(22),
            permission: at(23),
            alignment: at(25),
            flags: at(28),
        };
        if q.address.checked_add(q.length).is_none()
            || (q.op <= 5 && (q.address | q.length) != 0)
            || (q.op >= 6 && (q.address == 0 && q.op != 10 || q.length == 0))
            || (q.op == 9 && (q.address | q.length) % 4096 != 0)
            || (q.op != 10 && bytes[176..232] != [0; 56])
            || (q.op == 10
                && (q.action > 6
                    || q.permission > 5
                    || (q.action != 0 && q.alignment != 4096)
                    || (!matches!(q.action, 0 | 2 | 3) && q.permission != 0)
                    || at(24) != 0
                    || at(26) != u64::MAX
                    || at(27) != 0
                    || q.flags & !2 != 0
                    || (q.action != 0 && q.flags != 0)
                    || q.length % 4096 != 0
                    || q.alignment < 4096
                    || !q.alignment.is_power_of_two()
                    || q.alignment > 1 << 38
                    || ((q.action != 0 || q.flags == 2)
                        && (q.address == 0 || q.address % q.alignment != 0))))
        {
            return Err(-95);
        }
        self.sequence.record(q.seq);
        Ok(q)
    }
}
