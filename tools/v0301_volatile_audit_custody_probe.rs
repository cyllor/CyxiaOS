//! Host diagnostic of the actual three stopped-writer recovery audit slots.
//! The caller, successful copyout and stopped-writer facts are fixture inputs;
//! this is not native execution or consumer-generation takeover evidence.
use cyxia_kernel_core::control_plane::{
    Identity,
    control_rpc_v1::{Admission, Caller, Error, RpcTable, State},
};
use cyxia_kernel_core::security::recovery_proof_v2::{
    DegradedEvent, DegradedEventKind, RecoveryAccumulator, RecoveryProofV2,
};
#[path = "../kernel/src/arch/aarch64/production/observations/audit_record.rs"]
mod audit_record;
#[path = "../user/v0199-control/audit.rs"]
mod client;
use audit_record::Custody;

fn caller() -> Caller {
    Caller { boot_epoch: 7, holder: Identity { id: 11, generation: 1 },
        role: 11, endpoint: 177, cap: 19 }
}
fn proofs() -> [RecoveryProofV2; 4] {
    core::array::from_fn(|i| {
        let mut acc = RecoveryAccumulator::new(7, i as u32, 1).unwrap();
        if i != 0 {
            acc.record(&DegradedEvent { event_id: 1, event_digest: [i as u8; 32],
                object_id: 0, object_generation: 1, kind: DegradedEventKind::OtherCritical,
                failure_code: 0x24 }).unwrap();
            acc.takeover_stopped_writer(7, i as u32, 1, 1).unwrap();
        }
        *acc.proof()
    })
}
fn scans(s: &Custody) -> [[u8; 144]; 4] {
    core::array::from_fn(|i| s.read(i as u64))
}
fn delivered() -> (Custody, [[u8; 144]; 4]) {
    let mut s = Custody::from_handoffs(7, &proofs()).unwrap();
    let records = scans(&s);
    for n in 1..=3 {
        assert_eq!(&records[n-1][8..16], &(n as u64).to_le_bytes());
        s.delivered(caller(), n as u64, &records[n-1][16..]).unwrap();
    }
    (s, records)
}

#[test]
fn all_ack_orders_preserve_contiguous_custody_and_retry() {
    for order in [[1u64,2,3],[1,3,2],[2,1,3],[2,3,1],[3,1,2],[3,2,1]] {
        let (mut s, records) = delivered();
        for n in order {
            let digest = &records[(n-1) as usize][112..];
            let before = scans(&s);
            let watermark = s.released;
            if n == watermark + 1 {
                assert_eq!(s.check_ack(caller(), n, digest), Ok((n-1) as usize));
                assert_eq!(s.release(caller(), n, digest), Ok(()));
                assert_eq!(s.released, n);
            } else {
                assert_eq!(s.check_ack(caller(), n, digest), Err(Error::Conflict), "order {order:?}, seq {n}");
                assert_eq!(s.release(caller(), n, digest), Err(Error::Conflict));
                assert_eq!(s.released, watermark);
                assert_eq!(scans(&s), before);
            }
        }
        // Rejected records are still delivered, and can be ACKed in order.
        for n in (s.released+1)..=3 {
            s.release(caller(), n, &records[(n-1) as usize][112..]).unwrap();
        }
        assert_eq!(s.released, 3);
        assert_eq!(scans(&s), [[0;144];4]);
        for n in 1..=3 {
            assert_eq!(s.release(caller(), n, &records[(n-1) as usize][112..]), Err(Error::Stale));
        }
        assert_eq!(s.released, 3);
        println!("order {order:?}: contiguous release, rejected records retried, no double release");
    }
}

#[test]
fn denial_does_not_weaken_existing_identity_and_digest_checks() {
    let (mut s, records) = delivered();
    let before = scans(&s);
    let c = caller();
    for n in 1..=3 {
        let digest = &records[(n-1) as usize][112..];
        let mut wrong = digest.to_vec(); wrong[0] ^= 1;
        assert_eq!(s.release(c, n, &wrong), Err(Error::Conflict));
        assert_eq!(s.release(c, n, &digest[..31]), Err(Error::Conflict));
        for other in [Caller {boot_epoch: 8, ..c}, Caller {role: 2, ..c},
            Caller {cap: 20, ..c}, Caller {endpoint: 178, ..c},
            Caller {holder: Identity { id: 11, generation: 2 }, ..c}] {
            assert_eq!(s.release(other, n, digest), Err(Error::Auth));
        }
    }
    for n in [0, 4, u64::MAX] {
        assert_eq!(s.release(c, n, &records[0][112..]), Err(Error::Stale));
    }
    assert_eq!(s.released, 0);
    assert_eq!(scans(&s), before);
}

fn request(op: u16, seq: u64, cursor: u64, digest: &[u8]) -> Vec<u8> {
    let mut req = vec![0; if op == 1 {64} else {96}];
    req[..8].copy_from_slice(&[0x51,0x43,0x59,0x43,1,0,48,0]);
    req[8..10].copy_from_slice(&op.to_le_bytes());
    let len = (req.len()-48) as u32;
    req[12..16].copy_from_slice(&len.to_le_bytes());
    for (at,v) in [(16,seq),(24,seq-1),(32,1),(40,300),(48,1),(56,cursor)] {
        req[at..at+8].copy_from_slice(&v.to_le_bytes());
    }
    req[64..].copy_from_slice(digest);
    req
}
#[test]
fn rpc_rejects_skipping_then_preserves_exact_replay_and_ordered_ack() {
    let c = caller();
    let mut s = Custody::from_handoffs(7, &proofs()).unwrap();
    let mut table = RpcTable::new(); table.bind(c, false).unwrap();
    let read = request(1, 1, 1, &[]);
    let Admission::Execute(ticket) = table.admit(c,&read,192,1,400,1, |_|Ok(())).unwrap() else {panic!()};
    let reply = table.complete(ticket,State::Done,0,1,&s.read(1),||Ok(())).unwrap();
    let wire: &[u8;192] = reply.bytes().try_into().unwrap();
    assert!(client::valid_reply(wire,1,1,1));
    let (next,digest) = client::read_record(wire,7,1).unwrap();
    assert_eq!(next,2);
    s.delivered(c,next,&wire[64..]).unwrap();
    let skip = request(2,2,next,&digest);
    let before = scans(&s);
    assert_eq!(table.admit_live(c,&skip,48,2,400,1,|live| if live == c {Ok(())} else {Err(Error::Auth)},
        |_|s.check_ack(c,next,&digest).map(|_|())), Err(Error::Conflict));
    assert_eq!(s.released,0);
    assert_eq!(scans(&s),before);
    assert_eq!(table.admit(c,&read,192,3,400,1, |_|panic!("exact replay must not reauthorize")).unwrap(), Admission::Replay(reply));
    for n in 1..=3 {
        let seq = n*2;
        let read = request(1,seq,n-1,&[]);
        let Admission::Execute(ticket) = table.admit(c,&read,192,4,400,1, |_|Ok(())).unwrap() else {panic!()};
        let frame = table.complete(ticket,State::Done,0,1,&s.read(n-1),||Ok(())).unwrap();
        let wire: &[u8;192] = frame.bytes().try_into().unwrap();
        assert!(client::valid_reply(wire,1,seq,1));
        let (actual,digest) = client::read_record(wire,7,n-1).unwrap();
        assert_eq!(actual,n);
        s.delivered(c,n,&wire[64..]).unwrap();
        let ack = request(2,seq+1,n,&digest);
        let Admission::Execute(ticket) = table.admit(c,&ack,48,5,400,1, |_|s.check_ack(c,n,&digest).map(|_|())).unwrap() else {panic!()};
        let ack_reply = table.complete(ticket,State::Done,0,1,&[],||s.release(c,n,&digest)).unwrap();
        assert!(client::valid_reply(ack_reply.bytes(),2,seq+1,1));
        assert_eq!(table.admit(c,&ack,48,301,400,1, |_|panic!("exact replay must not release again")).unwrap(), Admission::Replay(ack_reply));
        assert_eq!(s.released,n);
    }
    assert_eq!(scans(&s),[[0;144];4]);
}
