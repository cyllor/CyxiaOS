// Reuse the signed FILE transaction suite's disk, mount, authorizer and FSYNC
// helpers. No host socket or external destination participates in this test.
include!("../../../kernel-core/tests/file_transactions_v1.rs");

use super::{BUFFER_SIZE, Link, Rc, RefCell, Storage, Tcp, TestPort, config};
use cyxia_ai_fs::effect_receipt::{
    EffectDigest, EffectKey, EffectReceiptStore, FileBinding, Knowledge, PrincipalId,
    ReceiptCaller, ServiceRef, TransportRef,
};
use cyxia_kernel_core::{
    control_plane::Identity,
    security::{
        file_receipt_query_v4::EffectBinding, file_service_v4::transactions::BindingAccess,
        recovery_v1::retire_checkpointed_log,
    },
};
use cyxia_net_transport::{
    connection_pool::{ConnectionKey, ConnectionPool},
    stream_window::{
        Error as WindowError, Poll, StreamKey, StreamLimits, StreamWindow,
        tool::{EffectGrant, EffectRequest, ReplyAdmission, SendStatus},
    },
};

const REQUEST: &[u8] = b"controlled-service/request";

fn loopback(
    store: &mut EffectReceiptStore,
    caller: ReceiptCaller,
    frozen: FileBinding,
    cold: bool,
) {
    let link = Rc::new(RefCell::new(Link::default()));
    let mut rx = [0; BUFFER_SIZE];
    let mut tx = [0; BUFFER_SIZE];
    let mut brx = [0; BUFFER_SIZE];
    let mut btx = [0; BUFFER_SIZE];
    let (mut sa, mut sb) = ([Storage::EMPTY], [Storage::EMPTY]);
    let mut client = Tcp::new(
        TestPort {
            link: link.clone(),
            a: true,
        },
        config(true),
        0,
        &mut rx,
        &mut tx,
        &mut sa,
    )
    .unwrap();
    let mut peer = Tcp::new(
        TestPort { link, a: false },
        config(false),
        0,
        &mut brx,
        &mut btx,
        &mut sb,
    )
    .unwrap();
    peer.listen().unwrap();
    let effect = frozen.effect;
    let connection = ConnectionKey {
        security_domain: 1,
        subject: effect.principal.id.try_into().unwrap(),
        protocol: 6,
        address: config(true).peer,
        port: config(true).peer_port,
        trust_generation: 1,
        authorization_generation: effect.principal.generation,
        network: 1,
    };
    let mut pool = ConnectionPool::<1>::new();
    let ticket = pool.acquire(connection).unwrap().ticket;
    client
        .connect_checked(&mut pool, ticket, connection)
        .unwrap();
    for ms in 1..25 {
        client.poll(ms).unwrap();
        peer.poll(ms).unwrap();
    }
    let mut window = StreamWindow::<1, 2>::new();
    let key = StreamKey {
        request_key: 77,
        effect_key: effect.effect_key,
    };
    let stream = window
        .open_checked(
            &pool,
            ticket,
            key,
            StreamLimits {
                send_credit: 512,
                recv_credit: 128,
            },
        )
        .unwrap();
    let request = EffectRequest {
        stream,
        transport: TransportRef(effect.transport_ref),
        deadline_ns: 500_000_000,
        wire: REQUEST,
    };
    let grant = EffectGrant {
        connection,
        caller,
        service: ServiceRef(effect.service.id),
        digest: EffectDigest(effect.digest_ref),
        now_ns: 25_000_000,
    };
    // This fixture restricts authorization to the in-process peer. It derives
    // the full digest from the actual frame independently of the opaque ref.
    let authorize = |frame: EffectRequest<'_>| {
        let mut checked = frozen;
        checked.effect.request_digest = Sha256::digest(frame.wire).into();
        Some((grant, checked))
    };
    assert_eq!(
        window.send_file_effect(
            &mut client,
            &pool,
            store,
            EffectRequest {
                wire: b"changed",
                ..request
            },
            authorize
        ),
        Err(WindowError::Conflict)
    );
    assert_eq!(
        window.send_effect(&mut client, &pool, store, request, |_| Some(grant)),
        Err(WindowError::Conflict)
    );
    let mut stale = frozen;
    stale.effect.service.generation += 1;
    assert_eq!(
        window.send_file_effect(&mut client, &pool, store, request, |_| Some((grant, stale))),
        Err(WindowError::Conflict)
    );
    let queued = window.send_file_effect(&mut client, &pool, store, request, authorize);
    if cold {
        assert_eq!(queued, Err(WindowError::Pending));
    } else {
        assert_eq!(queued, Ok(SendStatus::Queued));
        assert_eq!(
            window.send_file_effect(&mut client, &pool, store, request, authorize),
            Ok(SendStatus::Duplicate)
        );
    }
    let mut received = Vec::new();
    let mut data = [0; 128];
    for ms in 25..100 {
        client.poll(ms).unwrap();
        peer.poll(ms).unwrap();
        if let Ok(n) = peer.receive_tls(&mut data) {
            received.extend_from_slice(&data[..n]);
        }
    }
    if cold {
        assert!(received.is_empty());
        assert_eq!(window.poll(stream), Ok(Poll::Pending { next_seq: 0 }));
        assert_eq!(
            window.recover_file_effect(&pool, store, stream, grant, stale),
            Err(WindowError::Conflict)
        );
        let original = window
            .recover_file_effect(&pool, store, stream, grant, frozen)
            .unwrap();
        assert_eq!(
            window.recover_file_effect(&pool, store, stream, grant, frozen),
            Ok(original)
        );
        assert_eq!(original.submit_id, effect.transport_ref);
        assert_eq!(original.effect_key, effect.effect_key);
        assert_eq!(
            window.deliver_to(stream, 110_000_000, |_| Err(WindowError::Credit)),
            Err(WindowError::Credit)
        );
        assert_eq!(window.poll(stream), Ok(Poll::Unknown(original)));
        assert_eq!(window.poll(stream), Ok(Poll::Pending { next_seq: 1 }));
        assert_eq!(window.delivery(stream).unwrap().bytes, 0);
        assert!(
            window
                .send_file_effect(&mut client, &pool, store, request, authorize)
                .is_err()
        );
        assert_eq!(
            window
                .drain_checked(&mut pool, ticket)
                .unwrap()
                .pending_unknowns,
            1
        );
        assert_eq!(
            window.reconcile_effect(store, stream, request.transport, caller, |_| panic!()),
            Err(WindowError::Pending)
        );
        assert_eq!(window.reclaim(stream), Err(WindowError::Pending));
        for ms in 100..150 {
            client.poll(ms).unwrap();
            peer.poll(ms).unwrap();
            assert!(peer.receive_tls(&mut data).is_err());
        }
        return;
    }
    assert_eq!(received, REQUEST);
    // The peer's response acknowledges receipt only. No business result
    // was observed before the simulated connection and power loss.
    peer.send_exact(b"received").unwrap();
    for ms in 100..160 {
        peer.poll(ms).unwrap();
        client.poll(ms).unwrap();
    }
    let reply = ReplyAdmission {
        stream,
        connection,
        submit_id: 92,
        seq: 1,
        now_ns: 160_000_000,
    };
    let mut response = [0; 4];
    // Admission, inspection and window backpressure all leave actual TCP
    // bytes in custody. No remote or business terminal fact is inferred.
    let changed = ConnectionKey {
        authorization_generation: connection.authorization_generation + 1,
        ..connection
    };
    for (candidate, err) in [
        (
            ReplyAdmission {
                connection: changed,
                ..reply
            },
            WindowError::Closed,
        ),
        (
            ReplyAdmission {
                now_ns: request.deadline_ns,
                ..reply
            },
            WindowError::Deadline,
        ),
    ] {
        assert_eq!(
            window.receive_tool_reply(&mut client, &pool, candidate, &mut response, |_| panic!()),
            Err(err)
        );
    }
    assert_eq!(
        window.receive_tool_reply(&mut client, &pool, reply, &mut response, |_| Err(
            WindowError::Conflict
        )),
        Err(WindowError::Conflict)
    );
    assert_eq!(response, [0; 4]);
    assert_eq!(
        window.receive_tool_reply(&mut client, &pool, reply, &mut response, |bytes| {
            assert_eq!(bytes, b"rece");
            Ok(92)
        }),
        Ok(4)
    );
    assert_eq!(&response, b"rece");
    let tail = ReplyAdmission {
        submit_id: 93,
        seq: 2,
        now_ns: 161_000_000,
        ..reply
    };
    assert_eq!(
        window.receive_tool_reply(&mut client, &pool, tail, &mut response, |_| Ok(93)),
        Err(WindowError::Capacity)
    );
    assert_eq!(&response, b"rece");
    assert_eq!(
        window.deliver_to(stream, 161_000_000, |_| Err(WindowError::Credit)),
        Err(WindowError::Credit)
    );
    assert_eq!(window.delivery(stream).unwrap().bytes, 0);
    assert!(
        matches!(window.deliver_to(stream,161_000_000,|_|Ok(())), Ok(Poll::Chunk(fact)) if fact.len == 4)
    );
    assert_eq!(
        window.receive_tool_reply(
            &mut client,
            &pool,
            ReplyAdmission {
                now_ns: 159_000_000,
                ..tail
            },
            &mut response,
            |_| panic!()
        ),
        Err(WindowError::Stale)
    );
    assert_eq!(
        window.receive_tool_reply(&mut client, &pool, tail, &mut response, |bytes| {
            assert_eq!(bytes, b"ived");
            Ok(93)
        }),
        Ok(4)
    );
    assert_eq!(&response, b"ived");
    assert!(
        matches!(window.deliver_to(stream,162_000_000,|_|Ok(())), Ok(Poll::Chunk(fact)) if fact.len == 4)
    );
    let delivered = window.delivery(stream).unwrap();
    assert_eq!(delivered.bytes, 8);
    assert_eq!(delivered.first_packet_ns, Some(160_000_000));
    assert_eq!(delivered.first_output_ns, Some(161_000_000));
    assert_eq!(delivered.terminal_ns, None);
    client.abort();
    assert_eq!(
        window
            .drain_checked(&mut pool, ticket)
            .unwrap()
            .pending_unknowns,
        1
    );
    assert_eq!(window.reclaim(stream), Err(WindowError::Pending));
}

#[test]
fn file_bound_tcp_response_then_power_cut_never_rearms_the_send() {
    let config = check_policy(CONFIG);
    let (mut disk, sb, mounted) = initialize(&config);
    let initial = owner(&config, &mounted);
    let (_, file, key) = stage_file(&mut disk, sb, &initial);
    let effect = EffectBinding {
        effect_key: 47,
        digest_ref: 31,
        request_digest: Sha256::digest(REQUEST).into(),
        principal: config.principals()[0],
        service: Identity {
            id: 12,
            generation: 3,
        },
        object: Identity {
            id: 15,
            generation: 6,
        },
        transport_ref: 91,
    };
    let caller = ReceiptCaller {
        principal: PrincipalId(effect.principal.id),
        view_generation: 1,
    };
    let prepare = |store: &mut EffectReceiptStore, caller| {
        store
            .prepare(caller, EffectKey(47), EffectDigest(31), ServiceRef(12))
            .unwrap()
            .receipt
    };
    let mut page = [0; BLOCK];
    effect.freeze_page(key, &mut page).unwrap();
    let mut frozen = (BLOCK as u64).to_le_bytes().to_vec();
    frozen.extend_from_slice(&page);
    let request = frame(5, key.request_id().unwrap(), &1u64.to_le_bytes());
    let (admission, ledger) = admit(&initial, key, file, 1 << 13, &request, &frozen);
    let job = FsyncJob {
        config: &config,
        mounted: &mounted,
        admission: &admission,
        ledger: &ledger,
        inode_id: file.inode,
        cap_selector: CAP,
        frame: &request,
        key,
        grown_size: Some(BLOCK),
        pages: &[&page],
    };
    let operation_digest = admission.request().operation_digest;
    let query = |writer: &mut RedoWriter<'_, PowerDisk>, view: &MountEvidence| {
        let caller = ReceiptQueryCaller {
            principal_id: effect.principal.id,
            boot_epoch: view.boot.boot_epoch,
            service_generation: 1,
        };
        let current = owner(&config, view);
        let access = BindingAccess {
            caller,
            object: file,
            live_view_epoch: 0,
        };
        let mut work = Box::new(Workspace::new());
        let outcome =
            current.bound_effect(writer, &mut work, access, key, operation_digest, effect);
        if outcome.is_ok() {
            let stale = BindingAccess {
                object: Object {
                    acl_generation: file.acl_generation + 1,
                    ..file
                },
                ..access
            };
            assert_eq!(
                current.bound_effect(writer, &mut work, stale, key, operation_digest, effect),
                Err(Error::Unauthorized)
            );
        }
        outcome
    };
    let mut journal = Box::new(RecoveryWorkspace::new());
    {
        let mut active = EffectReceiptStore::new();
        let reserved = prepare(&mut active, caller);
        let mut writer = RedoWriter::open(&mut disk, &mut journal, sb).unwrap();
        let mut work = Box::new(FsyncWorkspace::new());
        commit_segment_with_floor(&mut writer, &job, &mut work, ROOT, |_| Ok(())).unwrap();
        assert_eq!(query(&mut writer, &mounted), Err(Error::Unknown));
        let done =
            commit_segment_with_floor(&mut writer, &job, &mut work, ROOT, |_| Ok(())).unwrap();
        let confirmed = mount(&mut writer.committed_view(), sb, &config);
        let proof = query(&mut writer, &confirmed).unwrap();
        let held = active
            .bind_file(caller, &reserved, &proof, Some(done))
            .unwrap();
        let binding = active.file_binding(caller, &held.receipt).unwrap().unwrap();
        loopback(&mut active, caller, binding, false);
        assert_eq!(active.counts().unknown, 1);
    }
    disk.cut();
    let mut journal = Box::new(RecoveryWorkspace::new());
    let sb = recover_checkpoint(&mut disk, &mut journal, |io, sb| {
        assert_eq!(mount(io, sb, &config).boot.boot_epoch, 1);
        Ok(())
    })
    .unwrap();
    retire_checkpointed_log(&mut disk, &mut journal, sb).unwrap();
    let mut writer = RedoWriter::open(&mut disk, &mut journal, sb).unwrap();
    let state = TlsBootPolicy::new(&config, None)
        .unwrap()
        .resident_state(2)
        .unwrap();
    let boot = BootEpochStoreV1 {
        fs_uuid: sb.fs_uuid,
        boot_epoch: 2,
    };
    writer
        .append(
            writer.prepare(2).unwrap(),
            &[
                RedoImage {
                    home: SECURITY,
                    contents: &state.encode().unwrap(),
                },
                RedoImage {
                    home: BOOT,
                    contents: &boot.encode().unwrap(),
                },
            ],
            |_| Ok(()),
        )
        .unwrap();
    let after = mount(&mut writer.committed_view(), sb, &config);
    let proof = query(&mut writer, &after).unwrap();
    assert_eq!(proof.verified_boot_epoch(), 2);
    assert_eq!(proof.file_receipt().issued_boot_epoch, 1);
    // Re-read the committed file body independently of the receipt index.
    let offset = usize::from(file.inode) * INODE_BYTES;
    let mut committed = [0; BLOCK];
    writer
        .read_committed(INODE_START + (offset / BLOCK) as u32, &mut committed)
        .unwrap();
    let at = offset % BLOCK;
    let inode = Inode::decode(&committed[at..at + INODE_BYTES]).unwrap();
    assert_eq!(inode.size, BLOCK as u64);
    writer
        .read_committed(inode.physical(0).unwrap(), &mut committed)
        .unwrap();
    assert_eq!(committed, page);
    let mut recovered = EffectReceiptStore::new();
    let previous = caller;
    let caller = ReceiptCaller {
        principal: previous.principal,
        view_generation: recovered.advance_view(2).unwrap(),
    };
    let reserved = prepare(&mut recovered, caller);
    let held = recovered
        .bind_file(caller, &reserved, &proof, None)
        .unwrap();
    let binding = recovered
        .file_binding(caller, &held.receipt)
        .unwrap()
        .unwrap();
    assert!(
        recovered
            .query(previous, EffectKey(47), EffectDigest(31))
            .is_err()
    );
    loopback(&mut recovered, caller, binding, true);
    assert_eq!(
        recovered
            .query(caller, EffectKey(47), EffectDigest(31))
            .unwrap()
            .knowledge,
        Knowledge::Unknown
    );
    assert_eq!(recovered.counts().unknown, 1);
}
