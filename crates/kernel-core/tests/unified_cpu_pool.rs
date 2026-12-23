#![cfg(feature = "unified-cpu-pool")]

use core::num::NonZeroU64;
use cyxia_kernel_core::control_plane::Identity;
use cyxia_kernel_core::unified_cpu_pool::*;

fn thread(id: u64) -> Identity {
    Identity { id, generation: 1 }
}

fn cpu(id: u64, generation: u64) -> CpuRef {
    CpuRef::from_u64(id, generation).unwrap()
}

fn sequence(value: u64) -> NonZeroU64 {
    NonZeroU64::new(value).unwrap()
}

#[test]
fn cpu0_and_sparse_ids_are_opaque_and_zero_generation_is_rejected() {
    let boot = cpu(0, 1);
    assert_eq!(boot.cpu_id(), 0);
    assert_eq!(boot.cpu_generation().get(), 1);

    let sparse = cpu(1 << 40, 1);
    let high = cpu(u64::MAX, 1);
    assert_ne!(boot, sparse);
    assert_ne!(sparse, high);
    assert_ne!(cpu(0, 1), cpu(0, 2));

    assert_eq!(CpuRef::from_u64(0, 0), Err(Error::ZeroCpuGeneration));
    assert_eq!(CpuRef::from_u64(1 << 40, 0), Err(Error::ZeroCpuGeneration));

    // CPU0 is not special: a migration to CPU0 follows the same rule.
    let source = cpu(1 << 40, 3);
    let mut owner = OwnerState::new(thread(9), source, OwnerEpoch::FIRST).unwrap();
    let dispatch = owner.start_dispatch(source).unwrap();
    let proof = dispatch.stop(StopOutcome::Returned);
    let moved = owner.commit_migration(proof, boot, boot).unwrap();
    assert_eq!(moved.cpu(), boot);
    assert_eq!(moved.owner_epoch(), OwnerEpoch::new(2).unwrap());
    assert_eq!(moved.thread(), thread(9));
    assert_eq!(owner.revalidate(boot), Ok(()));
}

#[test]
fn dispatch_pins_exact_identity_and_rejects_busy_and_stale_generation() {
    let source = cpu(0, 1);
    let stale = source.next_generation().unwrap();
    assert_ne!(source, stale);

    assert_eq!(
        OwnerState::new(
            Identity {
                id: 0,
                generation: 1,
            },
            source,
            OwnerEpoch::FIRST
        )
        .unwrap_err(),
        Error::InvalidThread
    );

    let mut owner = OwnerState::new(thread(3), source, OwnerEpoch::FIRST).unwrap();
    assert_eq!(owner.revalidate(stale), Err(Error::StaleCpu));
    assert_eq!(validate_current_cpu(source, stale), Err(Error::StaleCpu));
    assert_eq!(owner.start_dispatch(stale).err(), Some(Error::StaleCpu));
    assert!(owner.is_stopped());
    assert_eq!(owner.in_flight(), None);

    let handle = owner.start_dispatch(source).unwrap();
    let identity = handle.identity();
    assert_eq!(identity.thread(), thread(3));
    assert_eq!(identity.cpu(), source);
    assert_eq!(identity.owner_epoch(), OwnerEpoch::FIRST);
    assert_eq!(identity.sequence(), sequence(1));

    assert_eq!(owner.start_dispatch(source).err(), Some(Error::Busy));
    assert_eq!(owner.in_flight(), Some(identity));

    let proof = handle.stop(StopOutcome::Returned);
    assert_eq!(owner.commit_stop(proof), Ok(StopOutcome::Returned));
    assert!(owner.is_stopped());

    let second = owner.start_dispatch(source).unwrap();
    assert_eq!(second.identity().sequence(), sequence(2));
    assert_eq!(owner.start_dispatch(source).err(), Some(Error::Busy));

    // The same CPU id with another generation is never the same instance.
    assert_eq!(owner.revalidate(stale), Err(Error::StaleCpu));
}

#[test]
fn proof_binds_exact_thread_owner_epoch_sequence_and_cpu_generation() {
    let source = cpu(0, 2);
    let owner_epoch = OwnerEpoch::new(5).unwrap();
    let owner_thread = thread(11);
    let mut owner = OwnerState::new(owner_thread, source, owner_epoch).unwrap();
    let handle = owner.start_dispatch(source).unwrap();
    let dispatch = handle.identity();
    let proof = handle.stop(StopOutcome::Returned);

    // A proof for this owner does not validate another dispatch identity.
    let next = DispatchIdentity::new(owner_thread, owner_epoch, sequence(2), source).unwrap();
    assert_eq!(
        owner.identity().validate_stop(next, &proof),
        Err(Error::StaleDispatch)
    );
    let other_generation =
        DispatchIdentity::new(owner_thread, owner_epoch, dispatch.sequence(), cpu(0, 3)).unwrap();
    assert_eq!(
        owner.identity().validate_stop(other_generation, &proof),
        Err(Error::StaleDispatch)
    );
    let other_thread =
        DispatchIdentity::new(thread(12), owner_epoch, dispatch.sequence(), source).unwrap();
    assert_eq!(
        owner.identity().validate_stop(other_thread, &proof),
        Err(Error::StaleDispatch)
    );

    // The same dispatch identity under a newer owner epoch is a stale owner.
    let newer_epoch = OwnerEpoch::new(6).unwrap();
    let newer = OwnerState::new(owner_thread, source, newer_epoch).unwrap();
    let newer_dispatch =
        DispatchIdentity::new(owner_thread, newer_epoch, dispatch.sequence(), source).unwrap();
    assert_eq!(
        newer.identity().validate_stop(newer_dispatch, &proof),
        Err(Error::StaleOwner)
    );

    assert_eq!(
        owner.identity().validate_stop(dispatch, &proof),
        Ok(StopOutcome::Returned)
    );
    assert_eq!(owner.commit_stop(proof), Ok(StopOutcome::Returned));
    assert_eq!(owner.in_flight(), None);
}

#[test]
fn not_entered_is_a_stop_only_for_the_exact_dispatch() {
    let source = cpu(1 << 17, 4);
    let mut owner = OwnerState::new(thread(21), source, OwnerEpoch::FIRST).unwrap();
    let handle = owner.start_dispatch(source).unwrap();
    let dispatch = handle.identity();
    let proof = handle.stop(StopOutcome::NotEntered);

    let other = DispatchIdentity::new(thread(21), OwnerEpoch::FIRST, sequence(2), source).unwrap();
    assert_eq!(
        owner.identity().validate_stop(other, &proof),
        Err(Error::StaleDispatch)
    );
    assert_eq!(proof.dispatch(), dispatch);
    assert_eq!(proof.outcome(), StopOutcome::NotEntered);
    assert_eq!(
        owner.identity().validate_stop(dispatch, &proof),
        Ok(StopOutcome::NotEntered)
    );
    assert_eq!(owner.commit_stop(proof), Ok(StopOutcome::NotEntered));
    assert!(owner.is_stopped());
}

#[test]
fn migration_requires_a_matching_proof_and_advances_owner_epoch_once() {
    let source = cpu(0, 4);
    let target = cpu(1 << 20, 7);
    let target_replacement = target.next_generation().unwrap();
    let owner_thread = thread(31);

    let mut owner = OwnerState::new(owner_thread, source, OwnerEpoch::new(3).unwrap()).unwrap();
    let handle = owner.start_dispatch(source).unwrap();
    let dispatch = handle.identity();

    // A stale target generation is rejected before anything is consumed and
    // leaves the source in-flight owner unchanged.
    assert_eq!(
        validate_current_cpu(target, target_replacement),
        Err(Error::StaleCpu)
    );

    // A proof from another owner is refused and changes nothing.
    let mut other = OwnerState::new(thread(32), source, OwnerEpoch::new(3).unwrap()).unwrap();
    let other_handle = other.start_dispatch(source).unwrap();
    let other_proof = other_handle.stop(StopOutcome::Returned);
    assert_eq!(
        owner.commit_migration(other_proof, target, target).err(),
        Some(Error::StaleOwner)
    );
    assert_eq!(owner.cpu(), source);
    assert_eq!(owner.owner_epoch().get(), 3);
    assert_eq!(owner.in_flight(), Some(dispatch));

    // The exact proof commits the owner change and advances the epoch once.
    let proof = handle.stop(StopOutcome::Returned);
    let moved = owner.commit_migration(proof, target, target).unwrap();
    assert_eq!(moved.thread(), owner_thread);
    assert_eq!(moved.cpu(), target);
    assert_eq!(moved.owner_epoch().get(), 4);
    assert_eq!(owner.cpu(), target);
    assert_eq!(owner.owner_epoch().get(), 4);
    assert!(owner.is_stopped());

    // The old CPU reference is now stale for this owner.
    assert_eq!(owner.revalidate(source), Err(Error::StaleCpu));
    assert_eq!(owner.revalidate(target), Ok(()));
    assert_eq!(validate_current_cpu(source, target), Err(Error::StaleCpu));

    // Dispatch after migration keeps the thread identity and sequence, and
    // uses the new CPU instance and owner epoch.
    let second_handle = owner.start_dispatch(target).unwrap();
    let second = second_handle.identity();
    assert_eq!(second.thread(), owner_thread);
    assert_eq!(second.cpu(), target);
    assert_eq!(second.owner_epoch().get(), 4);
    assert_eq!(second.sequence(), sequence(2));

    // A dispatch identity from the old epoch cannot validate against the new
    // owner, and its proof cannot validate the new dispatch.
    let stale_epoch = DispatchIdentity::new(
        owner_thread,
        OwnerEpoch::new(3).unwrap(),
        sequence(2),
        target,
    )
    .unwrap();
    let current_proof = second_handle.stop(StopOutcome::Returned);
    assert_eq!(
        owner.identity().validate_stop(stale_epoch, &current_proof),
        Err(Error::StaleDispatch)
    );
    let old_owner = OwnerState::new(owner_thread, target, OwnerEpoch::new(3).unwrap()).unwrap();
    assert_eq!(
        old_owner.identity().validate_stop(second, &current_proof),
        Err(Error::StaleOwner)
    );
}

#[test]
fn migration_to_the_same_cpu_is_refused() {
    let source = cpu(5, 1);
    let mut owner = OwnerState::new(thread(41), source, OwnerEpoch::FIRST).unwrap();
    let handle = owner.start_dispatch(source).unwrap();
    let dispatch = handle.identity();
    let proof = handle.stop(StopOutcome::Returned);
    assert_eq!(
        owner.commit_migration(proof, source, source).err(),
        Some(Error::SameCpu)
    );
    assert_eq!(owner.cpu(), source);
    assert_eq!(owner.owner_epoch(), OwnerEpoch::FIRST);
    assert_eq!(owner.in_flight(), Some(dispatch));
}

#[test]
fn migration_epoch_exhaustion_changes_nothing() {
    let source = cpu(0, 1);
    let target = cpu(1, 1);
    let mut owner =
        OwnerState::new(thread(51), source, OwnerEpoch::new(u64::MAX).unwrap()).unwrap();
    let handle = owner.start_dispatch(source).unwrap();
    let dispatch = handle.identity();
    let proof = handle.stop(StopOutcome::Returned);
    assert_eq!(
        owner.commit_migration(proof, target, target),
        Err(Error::Exhausted)
    );
    assert_eq!(owner.cpu(), source);
    assert_eq!(owner.owner_epoch().get(), u64::MAX);
    assert_eq!(owner.in_flight(), Some(dispatch));
}

#[test]
fn counters_never_wrap() {
    assert_eq!(OwnerEpoch::new(0), Err(Error::ZeroOwnerEpoch));
    assert_eq!(OwnerEpoch::FIRST.get(), 1);
    assert_eq!(OwnerEpoch::new(2).unwrap().checked_next().unwrap().get(), 3);
    assert_eq!(
        OwnerEpoch::new(u64::MAX).unwrap().checked_next().err(),
        Some(Error::Exhausted)
    );
    assert_eq!(
        cpu(7, u64::MAX).next_generation().err(),
        Some(Error::Exhausted)
    );
    assert_eq!(cpu(7, 1).next_generation().unwrap(), cpu(7, 2));
}

#[test]
fn stopped_owner_refuses_a_second_stop_proof() {
    let source = cpu(0, 9);
    let owner_thread = thread(61);
    let mut owner = OwnerState::new(owner_thread, source, OwnerEpoch::FIRST).unwrap();
    let first = owner.start_dispatch(source).unwrap();
    let first_proof = first.stop(StopOutcome::Returned);

    // A separate handle with the same descriptive identity is only test
    // furniture for the "no in-flight dispatch" branch: the real adapter owns
    // exactly one OwnerState and a DispatchHandle yields at most one proof.
    let mut twin = OwnerState::new(owner_thread, source, OwnerEpoch::FIRST).unwrap();
    let twin_handle = twin.start_dispatch(source).unwrap();
    let twin_proof = twin_handle.stop(StopOutcome::NotEntered);

    assert_eq!(owner.commit_stop(first_proof), Ok(StopOutcome::Returned));
    assert_eq!(owner.commit_stop(twin_proof), Err(Error::NoInFlight));
    assert!(owner.is_stopped());
    assert_eq!(owner.owner_epoch(), OwnerEpoch::FIRST);
}

#[test]
fn public_constructors_cannot_duplicate_an_existing_owner_or_dispatch_identity() {
    let source = cpu(0, 12);
    let owner_thread = thread(71);
    let mut owner = OwnerState::new(owner_thread, source, OwnerEpoch::FIRST).unwrap();
    let handle = owner.start_dispatch(source).unwrap();
    let identity = handle.identity();
    let proof = handle.stop(StopOutcome::Returned);

    // The same public constructor, with the same descriptive arguments,
    // receives a distinct non-forgeable instance tag.
    let mut twin = OwnerState::new(owner_thread, source, OwnerEpoch::FIRST).unwrap();
    let twin_handle = twin.start_dispatch(source).unwrap();
    let twin_identity = twin_handle.identity();
    assert_eq!(identity.thread(), twin_identity.thread());
    assert_eq!(identity.owner_epoch(), twin_identity.owner_epoch());
    assert_eq!(identity.sequence(), twin_identity.sequence());
    assert_eq!(identity.cpu(), twin_identity.cpu());
    assert_ne!(identity, twin_identity);
    assert_ne!(identity.instance(), twin_identity.instance());
    assert_ne!(owner.identity(), twin.identity());

    // A proof minted by the real owner is not accepted by the twin owner.
    assert_eq!(
        twin.identity()
            .validate_stop(twin_handle.identity(), &proof),
        Err(Error::StaleOwner)
    );
    let twin_handle = twin_handle.stop(StopOutcome::Returned);
    assert_eq!(twin.commit_stop(twin_handle), Ok(StopOutcome::Returned));
    assert!(twin.is_stopped());
    assert_eq!(owner.commit_stop(proof), Ok(StopOutcome::Returned));
    assert!(owner.is_stopped());

    // Independently constructed DispatchIdentity values are unique too; equal
    // description fields cannot reproduce a live identity.
    let first =
        DispatchIdentity::new(owner_thread, OwnerEpoch::FIRST, sequence(2), source).unwrap();
    let second =
        DispatchIdentity::new(owner_thread, OwnerEpoch::FIRST, sequence(2), source).unwrap();
    assert_ne!(first, second);
    assert_ne!(first.instance(), second.instance());
    assert_ne!(first.instance(), identity.instance());
}
