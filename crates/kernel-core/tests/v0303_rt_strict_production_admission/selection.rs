//! The production selector must not downgrade an unsatisfied strict request.
use super::*;
use policy::{Admitted, Request, select};

#[test]
fn missing_board_or_qualification_never_selects_general_or_soft() {
    assert_eq!(
        select::<2, 4, 3>(Request::Serial(None)).err(),
        Some(Fault::Unqualified)
    );
    let v = Valid::<2>::new();
    let current = live(&v);
    let mut registry = GrantRegistry::new(ONE);
    for missing in 0..3 {
        let request = native::StrictBoot {
            profile: v.profile.clone(),
            topology: &v.top,
            registry: &mut registry,
            now: at(0),
            live: (missing != 0).then_some(&current),
            qualification: (missing != 1).then_some((&v.evidence, &v.certificate)),
        };
        let result = select::<2, 4, 3>(Request::Serial(Some(request)));
        if missing < 2 {
            assert_eq!(result.err(), Some(Fault::Unqualified));
            continue;
        }
        let Admitted::Serial(mut domain) = result.unwrap() else {
            panic!("strict request silently downgraded");
        };
        let Action::Enter(dispatch) = domain.dispatch(&v.top, &current, at(100)).unwrap() else {
            panic!("no execution from qualified domain");
        };
        assert_eq!(domain.pending(), Some(dispatch));
        domain
            .settle(
                &v.top,
                dispatch,
                measured(dispatch, 100, 102),
                Exit::Published(42),
                |_| Ok(()),
                || (at(102), current),
            )
            .unwrap();
        assert!(domain.pending().is_none());
        assert_eq!(domain.receipts().count(), 1);
    }
}
