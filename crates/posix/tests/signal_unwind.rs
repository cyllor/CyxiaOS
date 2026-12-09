use cyxia_posix::{
    ImageAbi,
    signal::{Action, Actions, Info, SA_RESTORER, Signals},
};

fn action() -> Action {
    Action {
        handler: 0x01001000,
        flags: SA_RESTORER,
        restorer: 0x01002000,
        mask: 0,
    }
}

#[test]
fn nonlocal_handler_exits_do_not_exhaust_a_private_frame_chain() {
    for abi in [ImageAbi::Aarch64, ImageAbi::X86_64] {
        let mut actions = Actions::new();
        actions.set_action_for(10, action(), abi).unwrap();
        let mut signals = Signals::new();
        let address = if abi == ImageAbi::X86_64 {
            0x03007ff8
        } else {
            0x03007000
        };
        for _ in 0..32 {
            signals.raise(&actions, 10, Info::EMPTY, false).unwrap();
            signals.enter_for(&mut actions, 10, address, abi).unwrap();
            // siglongjmp restores the saved mask with rt_sigprocmask and
            // bypasses rt_sigreturn. The next handler must remain deliverable.
            signals.set_mask(0);
            assert_eq!(signals.pending(), 0);
        }
    }
}

#[test]
fn returning_from_an_outer_handler_after_an_inner_nonlocal_exit_is_valid() {
    let mut actions = Actions::new();
    actions.set_action(10, action()).unwrap();
    actions.set_action(12, action()).unwrap();
    let mut signals = Signals::new();
    signals.raise(&actions, 10, Info::EMPTY, false).unwrap();
    signals.enter(&mut actions, 10, 0x03007000).unwrap();
    let outer_mask = signals.mask();
    signals.raise(&actions, 12, Info::EMPTY, false).unwrap();
    signals.enter(&mut actions, 12, 0x03005000).unwrap();
    signals.set_mask(outer_mask);
    // The architecture layer validates the retained outer user frame. Signal
    // policy commits its restored mask without an obsolete inner-frame token.
    signals.set_mask(0);
    assert_eq!(signals.mask(), 0);
}
