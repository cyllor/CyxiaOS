use cyxia_posix::{
    Errno, ImageAbi,
    signal::{Action, SA_RESTART, SA_RESTORER, SA_SIGINFO, restartable_syscall},
};

#[test]
fn musl_arm_handler_accepts_restart_without_relaxing_pointer_or_flag_validation() {
    let action = Action {
        handler: 0x0100_7b18,
        flags: SA_RESTART | SA_RESTORER | SA_SIGINFO,
        restorer: 0x0100_add0,
        mask: 1 << 11,
    };
    assert_eq!(
        Action::decode_for(&action.encode(), ImageAbi::Aarch64),
        Ok(action)
    );
    for invalid in [
        Action {
            handler: action.handler + 1,
            ..action
        },
        Action {
            restorer: action.restorer + 1,
            ..action
        },
        Action {
            flags: action.flags & !SA_RESTORER,
            ..action
        },
        Action {
            flags: action.flags | 0x20,
            ..action
        },
        Action {
            handler: 1 << 48,
            ..action
        },
    ] {
        assert_eq!(invalid.validate_for(ImageAbi::Aarch64), Err(Errno::Inval));
    }
}

#[test]
fn arm_restart_uses_arm_numbers_and_keeps_timed_waits_interruptible() {
    for number in [32, 63, 64, 65, 66, 202, 203, 206, 207, 211, 212, 242, 260] {
        assert!(
            restartable_syscall(ImageAbi::Aarch64, number, [0; 6]),
            "{number}"
        );
    }
    for number in [0, 1, 22, 73, 82, 83, 101, 115, u64::MAX] {
        assert!(
            !restartable_syscall(ImageAbi::Aarch64, number, [0; 6]),
            "{number}"
        );
    }
    // 63 is read on Arm and uname on x86; never borrow the other ISA's map.
    assert!(!restartable_syscall(ImageAbi::X86_64, 63, [0; 6]));
    for operation in [0, 9, 128, 137] {
        let mut args = [0; 6];
        args[1] = operation;
        assert!(restartable_syscall(ImageAbi::Aarch64, 98, args));
        args[3] = 0x1000;
        assert!(!restartable_syscall(ImageAbi::Aarch64, 98, args));
    }
    for operation in [1, 3, 4, 10, 256] {
        let mut args = [0; 6];
        args[1] = operation;
        assert!(!restartable_syscall(ImageAbi::Aarch64, 98, args));
    }
}
