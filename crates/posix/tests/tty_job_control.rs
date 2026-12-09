use cyxia_posix::tty_job_control::{Access, Context, Decision, check};

fn background() -> Context {
    Context {
        background: true,
        orphaned: false,
        blocked: false,
        ignored: false,
        tostop: false,
    }
}

#[test]
fn foreground_or_noncontrolling_io_is_never_rejected_for_orphanhood() {
    for access in [Access::Read, Access::Write, Access::Change] {
        assert_eq!(
            check(
                access,
                Context {
                    background: false,
                    orphaned: true,
                    blocked: true,
                    ignored: true,
                    tostop: true,
                }
            ),
            Decision::Allow
        );
    }
}

#[test]
fn background_read_generates_ttin_without_requiring_tostop() {
    assert_eq!(check(Access::Read, background()), Decision::Signal(21));
}

#[test]
fn background_read_blocked_ignored_or_orphaned_fails_without_signal() {
    for context in [
        Context {
            blocked: true,
            ..background()
        },
        Context {
            ignored: true,
            ..background()
        },
        Context {
            orphaned: true,
            ..background()
        },
        Context {
            orphaned: true,
            ignored: true,
            blocked: true,
            ..background()
        },
    ] {
        assert_eq!(check(Access::Read, context), Decision::IoError);
    }
}

#[test]
fn background_write_without_tostop_allows_even_orphaned_groups() {
    assert_eq!(check(Access::Write, background()), Decision::Allow);
    assert_eq!(
        check(
            Access::Write,
            Context {
                orphaned: true,
                ..background()
            }
        ),
        Decision::Allow
    );
}

#[test]
fn background_write_with_tostop_generates_ttou() {
    assert_eq!(
        check(
            Access::Write,
            Context {
                tostop: true,
                ..background()
            }
        ),
        Decision::Signal(22)
    );
}

#[test]
fn background_write_blocked_or_ignored_ttou_allows_even_orphaned_groups() {
    for orphaned in [false, true] {
        for context in [
            Context {
                blocked: true,
                orphaned,
                tostop: true,
                ..background()
            },
            Context {
                ignored: true,
                orphaned,
                tostop: true,
                ..background()
            },
        ] {
            assert_eq!(check(Access::Write, context), Decision::Allow);
        }
    }
}

#[test]
fn background_orphaned_write_with_tostop_returns_eio() {
    assert_eq!(
        check(
            Access::Write,
            Context {
                orphaned: true,
                tostop: true,
                ..background()
            }
        ),
        Decision::IoError
    );
}

#[test]
fn terminal_state_changes_check_ttou_regardless_of_tostop() {
    for tostop in [false, true] {
        assert_eq!(
            check(
                Access::Change,
                Context {
                    tostop,
                    ..background()
                }
            ),
            Decision::Signal(22)
        );
        assert_eq!(
            check(
                Access::Change,
                Context {
                    tostop,
                    orphaned: true,
                    ..background()
                }
            ),
            Decision::IoError
        );
    }
}

#[test]
fn terminal_state_changes_allow_blocked_or_ignored_ttou() {
    for orphaned in [false, true] {
        for context in [
            Context {
                blocked: true,
                orphaned,
                ..background()
            },
            Context {
                ignored: true,
                orphaned,
                ..background()
            },
        ] {
            assert_eq!(check(Access::Change, context), Decision::Allow);
        }
    }
}
