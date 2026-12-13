#![cfg(feature = "native-owner-trial")]

use cyxia_posix::native_process::runtime_file::{FileKey, RuntimeObject};
use cyxia_posix::native_process::{Descriptors, Mapping};
use cyxia_posix::{Errno, OpenDescriptions, pipe::Pipes};

const KEY: FileKey = FileKey {
    generation: 7,
    object: 2,
};

#[test]
fn independent_open_and_dup_have_distinct_and_shared_offsets() {
    let objects = OpenDescriptions::new();
    let mut table = Descriptors::empty(&objects, 41);
    table.install_runtime_stdio().unwrap();
    let original = table.open_runtime_file(KEY, true, 16).unwrap();
    let alias = table.dup(original, 4, false).unwrap();
    let independent = table.open_runtime_file(KEY, false, 16).unwrap();
    assert_eq!((original, alias, independent), (3, 4, 5));
    assert_eq!(table.identity(original), table.identity(alias));
    assert_ne!(table.identity(original), table.identity(independent));
    let mut read = table.lease_runtime_read(alias, None).unwrap();
    read.commit(7).unwrap();
    read.finish().unwrap();
    assert_eq!(table.runtime_view(original).unwrap().offset, 7);
    assert_eq!(table.runtime_view(independent).unwrap().offset, 0);
    assert!(table.close_on_exec(original).unwrap());
    assert!(!table.close_on_exec(alias).unwrap());
    table.close_runtime_files().unwrap();
    assert_eq!(objects.snapshot().references, 0);
}

#[test]
fn in_flight_read_survives_shared_table_close_and_immediate_name_reuse() {
    let objects = OpenDescriptions::new();
    let mut table = Descriptors::empty(&objects, 41);
    table.install_runtime_stdio().unwrap();
    let original = table.open_runtime_file(KEY, false, 16).unwrap();
    let alias = table.dup(original, 4, false).unwrap();
    let mut read = table.lease_runtime_read(original, None).unwrap();
    let original_identity = read.identity().unwrap();
    table.close_runtime_file(original).unwrap();
    let reused = table
        .open_runtime_file(FileKey { object: 1, ..KEY }, false, 16)
        .unwrap();
    assert_eq!(reused, original);
    assert_ne!(table.identity(reused).unwrap(), original_identity);
    read.commit(13).unwrap();
    assert_eq!(table.runtime_view(alias).unwrap().offset, 13);
    assert_eq!(table.runtime_view(reused).unwrap().offset, 0);
    table.close_runtime_file(alias).unwrap();
    assert_eq!(objects.snapshot().inflight_references, 1);
    read.finish().unwrap();
    read.finish().unwrap();
    assert_eq!(objects.snapshot().inflight_references, 0);
    table.close_runtime_files().unwrap();
    assert_eq!(objects.snapshot().references, 0);
}

#[test]
fn shared_cursor_has_one_operation_owner_and_pread_keeps_offset() {
    let objects = OpenDescriptions::new();
    let mut table = Descriptors::empty(&objects, 41);
    table.install_runtime_stdio().unwrap();
    let fd = table.open_runtime_file(KEY, false, 16).unwrap();
    table.seek_runtime_file(fd, 9, 0, 100).unwrap();
    let mut read = table.lease_runtime_read(fd, Some(20)).unwrap();
    assert!(matches!(
        table.lease_runtime_read(fd, None),
        Err(Errno::Again)
    ));
    assert_eq!(table.seek_runtime_file(fd, 0, 0, 100), Err(Errno::Again));
    read.commit(3).unwrap();
    assert_eq!(read.position(), 23);
    assert_eq!(table.runtime_view(fd).unwrap().offset, 9);
    read.finish().unwrap();
    assert_eq!(table.seek_runtime_file(fd, -2, 1, 100), Ok(7));
    assert_eq!(table.seek_runtime_file(fd, -1, 2, 100), Ok(99));
    assert_eq!(table.seek_runtime_file(fd, -1, 0, 100), Err(Errno::Inval));
    table.close_runtime_files().unwrap();
}

#[test]
fn cancelled_and_zero_progress_reads_do_not_advance_cursor() {
    let objects = OpenDescriptions::new();
    let mut table = Descriptors::empty(&objects, 41);
    table.install_runtime_stdio().unwrap();
    let fd = table.open_runtime_file(KEY, false, 16).unwrap();
    let mut cancelled = table.lease_runtime_read(fd, None).unwrap();
    cancelled.finish().unwrap();
    assert_eq!(table.runtime_view(fd).unwrap().offset, 0);
    let mut partial = table.lease_runtime_read(fd, None).unwrap();
    partial.commit(5).unwrap();
    partial.finish().unwrap();
    assert_eq!(table.runtime_view(fd).unwrap().offset, 5);
    assert_eq!(objects.snapshot().inflight_references, 0);
    table.close_runtime_files().unwrap();
}

#[test]
fn prepared_exec_unshares_names_without_changing_peer_cloexec_or_offsets() {
    let objects = OpenDescriptions::new();
    let mut parent = Descriptors::empty(&objects, 41);
    parent.install_runtime_stdio().unwrap();
    let fd = parent.open_runtime_file(KEY, true, 16).unwrap();
    let alias = parent.dup(fd, 4, false).unwrap();
    let mut exec = parent.prepare_exec().unwrap();
    assert_eq!(exec.identity(fd), Err(Errno::Badf));
    assert!(parent.close_on_exec(fd).unwrap());
    let mut read = exec.lease_runtime_read(alias, None).unwrap();
    read.commit(11).unwrap();
    read.finish().unwrap();
    assert_eq!(parent.runtime_view(fd).unwrap().offset, 11);
    parent.close_runtime_files().unwrap();
    assert_eq!(exec.runtime_view(alias).unwrap().offset, 11);
    exec.close_runtime_files().unwrap();
    assert_eq!(objects.snapshot().references, 0);
}

#[test]
fn copied_child_table_retains_exact_alias_multiplicity_and_original_key() {
    let objects = OpenDescriptions::new();
    let mut parent = Descriptors::empty(&objects, 41);
    parent.install_runtime_stdio().unwrap();
    let fd = parent.open_runtime_file(KEY, true, 16).unwrap();
    let alias = parent.dup(fd, 4, false).unwrap();
    let maps = [fd, alias].map(|source| Mapping {
        source,
        destination: source,
        description: parent.identity(source).unwrap(),
    });
    let mut child = parent.prepare_child(42, &maps, true).unwrap();
    let mut read = child.lease_runtime_read(alias, None).unwrap();
    assert_eq!(read.key(), KEY);
    parent.close_runtime_files().unwrap();
    read.commit(4).unwrap();
    read.finish().unwrap();
    assert_eq!(child.runtime_view(fd).unwrap().offset, 4);
    assert!(child.close_on_exec(fd).unwrap());
    child.close_runtime_files().unwrap();
    assert_eq!(objects.snapshot().references, 0);
}

#[test]
fn streams_and_files_share_native_namespace_and_reject_capacity_without_side_effects() {
    let objects = OpenDescriptions::new();
    let mut table = Descriptors::empty(&objects, 41);
    let mut pipes = Pipes::new();
    table.install_runtime_stdio().unwrap();
    let output = table.dup(1, 3, false).unwrap();
    assert_eq!(
        table.runtime_view(output).unwrap().object,
        RuntimeObject::Stream(1)
    );
    let pair = table.pipe2(&mut pipes, 0).unwrap();
    assert_eq!(pair, [4, 5]);
    let fd = table.open_runtime_file(KEY, false, 7).unwrap();
    assert_eq!(fd, 6);
    let before = objects.snapshot();
    assert_eq!(table.open_runtime_file(KEY, false, 7), Err(Errno::Mfile));
    assert_eq!(objects.snapshot(), before);
    table.close_all(&mut pipes).unwrap();
    assert_eq!(objects.snapshot().references, 0);
}

#[test]
fn generation_zero_and_out_of_range_offsets_never_publish_metadata() {
    let objects = OpenDescriptions::new();
    let mut table = Descriptors::empty(&objects, 41);
    let before = objects.snapshot();
    assert_eq!(
        table.open_runtime_file(
            FileKey {
                generation: 0,
                ..KEY
            },
            false,
            16
        ),
        Err(Errno::Inval)
    );
    assert_eq!(objects.snapshot(), before);
    table.install_runtime_stdio().unwrap();
    let fd = table.open_runtime_file(KEY, false, 16).unwrap();
    let before = objects.snapshot();
    assert!(matches!(
        table.lease_runtime_read(fd, Some(u64::MAX)),
        Err(Errno::Inval)
    ));
    assert_eq!(objects.snapshot(), before);
    table.seek_runtime_file(fd, i64::MAX, 0, 1).unwrap();
    let mut read = table.lease_runtime_read(fd, None).unwrap();
    assert_eq!(read.commit(1), Err(Errno::Overflow));
    assert_eq!(table.runtime_view(fd).unwrap().offset, i64::MAX as u64);
    read.finish().unwrap();
    table.close_runtime_files().unwrap();
}

#[cfg(feature = "native-runtime-files-v1")]
#[test]
fn signed_file_namespace_preserves_capacity_without_expanding_native_ipc_grant() {
    let objects = OpenDescriptions::new();
    let limit = if cfg!(feature = "native-runtime-files-v2") {
        128
    } else {
        64
    };
    objects
        .set_boot_limits(cyxia_posix::limits::ObjectProfile {
            fds_per_process: 16,
            open_descriptions: 32 + limit,
            ..cyxia_posix::limits::PROFILE
        })
        .unwrap();
    let mut table = Descriptors::empty(&objects, 41);
    let mut pipes = Pipes::new();
    table.install_runtime_stdio().unwrap();
    for fd in 3..limit {
        assert_eq!(table.open_runtime_file(KEY, false, limit), Ok(fd as i32));
    }
    assert_eq!(table.runtime_descriptors(), limit);
    assert_eq!(
        table.open_runtime_file(KEY, false, limit),
        Err(Errno::Mfile)
    );
    table.close_runtime_file((limit - 1) as i32).unwrap();
    table.close_runtime_file((limit - 2) as i32).unwrap();
    let before = objects.snapshot();
    assert_eq!(
        table.pipe2(&mut pipes, 0),
        Err(Errno::Mfile),
        "unused high FILE names must not extend the signed native IPC table"
    );
    assert_eq!(table.dup(3, 16, false), Err(Errno::Inval));
    assert_eq!(objects.snapshot(), before);
    assert_eq!(
        table.dup_runtime_file(3, (limit - 1) as i32, false, limit),
        Ok((limit - 1) as i32)
    );
    let mut read = table.lease_runtime_read((limit - 1) as i32, None).unwrap();
    read.commit(6).unwrap();
    read.finish().unwrap();
    assert_eq!(table.runtime_view(3).unwrap().offset, 6);
    table.close_all(&mut pipes).unwrap();
    assert_eq!(objects.snapshot().references, 0);
}
