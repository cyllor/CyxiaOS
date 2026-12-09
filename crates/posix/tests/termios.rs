use cyxia_posix::pty::{
    CAPACITY, ECHOCTL, ECHOE, ECHOK, ECHOKE, ECHOPRT, IEXTEN, IUTF8, IXANY, IXOFF, IXON, NOFLSH,
    ReadTimer,
};
use cyxia_posix::{
    Errno,
    pty::{ECHO, ICANON, ISIG, Ptys, Termios},
};

fn pair() -> (Box<Ptys>, u64, u64) {
    let mut p = Box::new(Ptys::new());
    let m = p.open_master(10, 0).unwrap();
    p.lock(10, m, false).unwrap();
    let s = p.open_slave(10, p.number(10, m).unwrap(), 0).unwrap();
    (p, m, s)
}

#[test]
fn vmin_zero_returns_zero_without_permanent_eof() {
    let (mut p, m, s) = pair();
    let mut t = Termios::DEFAULT;
    t.local = 0;
    t.cc[6] = 0;
    p.set_termios(10, s, t, false, false).unwrap();
    let mut b = [0; 16];
    assert_eq!(p.read(10, s, &mut b), Ok(0));
    p.write(10, m, b"new").unwrap();
    assert_eq!(p.read(10, s, &mut b), Ok(3));
    assert_eq!(&b[..3], b"new");
}

#[test]
fn vmin_waits_without_consuming_a_short_queue() {
    let (mut p, m, s) = pair();
    let mut t = Termios::DEFAULT;
    t.local = 0;
    t.cc[6] = 3;
    p.set_termios(10, s, t, false, false).unwrap();
    p.write(10, m, b"ab").unwrap();
    assert_eq!(p.poll(10, s).unwrap() & 1, 0);
    assert_eq!(p.read(10, s, &mut [0; 16]), Err(Errno::Again));
    assert_eq!(p.pending(10, s), Ok(2));
    p.write(10, m, b"c").unwrap();
    assert_ne!(p.poll(10, s).unwrap() & 1, 0);
    let mut b = [0; 16];
    assert_eq!(p.read(10, s, &mut b), Ok(3));
    assert_eq!(&b[..3], b"abc");
}

#[test]
fn ixon_pauses_output_and_start_resumes_without_leaking_control_bytes() {
    let (mut p, m, s) = pair();
    let mut t = Termios::DEFAULT;
    t.local = 0;
    t.input = 0x400;
    t.cc[8] = 17;
    t.cc[9] = 19;
    p.set_termios(10, s, t, false, false).unwrap();
    p.write(10, s, b"queued").unwrap();
    p.write(10, m, &[19]).unwrap();
    assert_eq!(p.poll(10, m).unwrap() & 1, 0);
    assert_eq!(p.read(10, m, &mut [0; 20]), Err(Errno::Again));
    p.write(10, m, &[17]).unwrap();
    let mut b = [0; 20];
    assert_eq!(p.read(10, m, &mut b), Ok(6));
    assert_eq!(&b[..6], b"queued");
    assert_eq!(p.read(10, s, &mut b), Err(Errno::Again));
}

#[test]
fn extension_editing_quotes_signals_erases_words_and_delimits() {
    let (mut p, m, s) = pair();
    let mut t = Termios::DEFAULT;
    t.local = ICANON | ISIG | 0x8000;
    t.cc[14] = 23;
    t.cc[15] = 22;
    t.cc[11] = b';';
    t.cc[16] = b'!';
    p.set_termios(10, s, t, false, false).unwrap();
    p.controlling(10, s).unwrap();
    p.write(10, m, b"one two\x17new\x16\x03;").unwrap();
    let mut b = [0; 32];
    assert_eq!(p.read(10, s, &mut b), Ok(9));
    assert_eq!(&b[..9], b"one new\x03;");
    assert_eq!(p.take_signal(), None);
    p.write(10, m, b"next!").unwrap();
    assert_eq!(p.read(10, s, &mut b), Ok(5));
    assert_eq!(&b[..5], b"next!");
}

#[test]
fn utf8_erase_removes_one_encoded_character() {
    let (mut p, m, s) = pair();
    let mut t = Termios::DEFAULT;
    t.local = ICANON;
    t.input = 0x4000;
    p.set_termios(10, s, t, false, false).unwrap();
    p.write(10, m, "aé中".as_bytes()).unwrap();
    p.write(10, m, b"\x7f\n").unwrap();
    let mut b = [0; 32];
    assert_eq!(p.read(10, s, &mut b), Ok(4));
    assert_eq!(&b[..4], "aé\n".as_bytes());
}

#[test]
fn output_processing_tracks_columns_and_tabs() {
    let (mut p, m, s) = pair();
    let mut t = Termios::DEFAULT;
    t.local &= !ECHO;
    t.output = 1 | 8 | 16 | 32 | 0x1800;
    p.set_termios(10, s, t, false, false).unwrap();
    p.write(10, s, b"\rA\tB\r\n\r").unwrap();
    let mut b = [0; 32];
    let n = p.read(10, m, &mut b).unwrap();
    assert_eq!(&b[..n], b"A       B\n\n");
}

fn raw(p: &mut Ptys, s: u64, min: u8, time: u8) -> Termios {
    let mut t = Termios::DEFAULT;
    t.local = 0;
    t.input = 0;
    t.cc[6] = min;
    t.cc[5] = time;
    p.set_termios(10, s, t, false, false).unwrap();
    t
}

#[test]
fn timed_zero_min_starts_at_read_and_returns_zero_once() {
    let (mut p, m, s) = pair();
    raw(&mut p, s, 0, 1);
    let mut timer = ReadTimer::new();
    let mut b = [0; 20];
    assert_eq!(
        p.read_timed(10, s, &mut b, 100, &mut timer),
        Err(Errno::Again)
    );
    assert_eq!(timer.deadline(), Some(200));
    assert_eq!(
        p.read_timed(10, s, &mut b, 199, &mut timer),
        Err(Errno::Again)
    );
    assert_eq!(p.read_timed(10, s, &mut b, 200, &mut timer), Ok(0));
    assert_eq!(timer.deadline(), None);
    assert_eq!(
        p.read_timed(10, s, &mut b, 1000, &mut timer),
        Err(Errno::Again)
    );
    p.write_at(10, m, b"x", 1001).unwrap();
    assert_eq!(p.read_timed(10, s, &mut b, 1001, &mut timer), Ok(1));
    assert_eq!(b[0], b'x');
}

#[test]
fn interbyte_timer_waits_for_first_byte_and_restarts_on_each_arrival() {
    let (mut p, m, s) = pair();
    raw(&mut p, s, 3, 2);
    let mut timer = ReadTimer::new();
    let mut b = [0; 20];
    assert_eq!(
        p.read_timed(10, s, &mut b, 0, &mut timer),
        Err(Errno::Again)
    );
    assert_eq!(timer.deadline(), None);
    assert_eq!(
        p.read_timed(10, s, &mut b, 10_000, &mut timer),
        Err(Errno::Again)
    );
    p.write_at(10, m, b"a", 10_001).unwrap();
    assert_eq!(
        p.read_timed(10, s, &mut b, 10_050, &mut timer),
        Err(Errno::Again)
    );
    assert_eq!(timer.deadline(), Some(10_201));
    p.write_at(10, m, b"b", 10_200).unwrap();
    assert_eq!(
        p.read_timed(10, s, &mut b, 10_200, &mut timer),
        Err(Errno::Again)
    );
    assert_eq!(timer.deadline(), Some(10_400));
    assert_eq!(
        p.read_timed(10, s, &mut b, 10_399, &mut timer),
        Err(Errno::Again)
    );
    assert_eq!(p.read_timed(10, s, &mut b, 10_400, &mut timer), Ok(2));
    assert_eq!(&b[..2], b"ab");
}

#[test]
fn prebuffered_input_starts_interbyte_timer_at_new_read() {
    let (mut p, m, s) = pair();
    raw(&mut p, s, 3, 1);
    p.write_at(10, m, b"old", 1).unwrap();
    let mut timer = ReadTimer::new();
    let mut b = [0; 20];
    assert_eq!(p.read_timed(10, s, &mut b[..2], 5000, &mut timer), Ok(2));
    assert_eq!(
        p.read_timed(10, s, &mut b, 6000, &mut timer),
        Err(Errno::Again)
    );
    assert_eq!(timer.deadline(), Some(6100));
    assert_eq!(
        p.read_timed(10, s, &mut b, 6099, &mut timer),
        Err(Errno::Again)
    );
    assert_eq!(p.read_timed(10, s, &mut b, 6100, &mut timer), Ok(1));
    assert_eq!(b[0], b'd');
}

#[test]
fn nonblocking_small_count_and_hangup_bypass_minimum_safely() {
    let (mut p, m, s) = pair();
    raw(&mut p, s, 7, 0);
    p.write(10, m, b"ab").unwrap();
    assert_eq!(p.read(10, s, &mut [0; 2]), Ok(2));
    p.set_flags(10, s, cyxia_posix::O_NONBLOCK).unwrap();
    assert_eq!(p.read(10, s, &mut [0; 20]), Err(Errno::Again));
    p.write(10, m, b"one").unwrap();
    assert_eq!(p.read(10, s, &mut [0; 20]), Ok(3));
    p.set_flags(10, s, 0).unwrap();
    p.write(10, m, b"last").unwrap();
    p.close(10, m).unwrap();
    let mut b = [0; 20];
    assert_eq!(p.read(10, s, &mut b), Ok(4));
    assert_eq!(&b[..4], b"last");
    assert_eq!(p.read(10, s, &mut b), Ok(0));
}

#[test]
fn timed_read_restarts_on_termios_revision_and_rejects_stale_handle() {
    let (mut p, m, s) = pair();
    let mut t = raw(&mut p, s, 0, 4);
    let mut timer = ReadTimer::new();
    assert_eq!(
        p.read_timed(10, s, &mut [0; 10], 0, &mut timer),
        Err(Errno::Again)
    );
    t.cc[5] = 2;
    p.set_termios(10, s, t, false, false).unwrap();
    assert_eq!(
        p.read_timed(10, s, &mut [0; 10], 1000, &mut timer),
        Err(Errno::Again)
    );
    assert_eq!(timer.deadline(), Some(1200));
    p.close(10, s).unwrap();
    assert_eq!(
        p.read_timed(10, s, &mut [0; 10], 1200, &mut timer),
        Err(Errno::Badf)
    );
    assert_eq!(timer.deadline(), None);
    let fresh = p.open_slave(10, p.number(10, m).unwrap(), 0).unwrap();
    assert_ne!(fresh, s);
    assert_eq!(
        p.read_timed(10, fresh, &mut [0; 10], 5000, &mut timer),
        Err(Errno::Again)
    );
    assert_eq!(timer.deadline(), Some(5200));
}

#[test]
fn mode_changes_preserve_input_and_flush_is_explicit() {
    let (mut p, m, s) = pair();
    p.write(10, m, b"complete\npartial").unwrap();
    let t = raw(&mut p, s, 1, 0);
    let mut b = [0; 40];
    assert_eq!(p.read(10, s, &mut b), Ok(16));
    assert_eq!(&b[..16], b"complete\npartial");
    p.write(10, m, b"raw").unwrap();
    p.set_termios(10, s, Termios::DEFAULT, false, false)
        .unwrap();
    assert_eq!(p.read(10, s, &mut b), Ok(3));
    assert_eq!(&b[..3], b"raw");
    p.write(10, m, b"discard").unwrap();
    p.set_termios(10, s, t, true, false).unwrap();
    assert_eq!(p.read(10, s, &mut b), Err(Errno::Again));
}

#[test]
fn ixany_restarts_but_preserves_the_resuming_data_byte() {
    let (mut p, m, s) = pair();
    let mut t = raw(&mut p, s, 1, 0);
    t.input = IXON | IXANY;
    t.cc[8] = 17;
    t.cc[9] = 19;
    p.set_termios(10, s, t, false, false).unwrap();
    p.write(10, m, &[19]).unwrap();
    p.write(10, s, b"out").unwrap();
    p.write(10, m, b"x").unwrap();
    let mut b = [0; 10];
    assert_eq!(p.read(10, m, &mut b), Ok(3));
    assert_eq!(&b[..3], b"out");
    assert_eq!(p.read(10, s, &mut b), Ok(1));
    assert_eq!(b[0], b'x');
}

#[test]
fn ixoff_uses_priority_stop_start_and_releases_after_input_flush() {
    let (mut p, m, s) = pair();
    let mut t = raw(&mut p, s, 1, 0);
    t.input = IXOFF;
    t.cc[8] = 17;
    t.cc[9] = 19;
    p.set_termios(10, s, t, false, false).unwrap();
    p.flow(10, s, 0).unwrap();
    p.write(10, s, &[b'o'; CAPACITY]).unwrap();
    p.write(10, m, &[b'i'; CAPACITY * 3 / 4]).unwrap();
    let mut b = [0; CAPACITY];
    assert_eq!(p.read(10, m, &mut b[..1]), Ok(1));
    assert_eq!(b[0], 19);
    assert_eq!(p.read(10, s, &mut b[..CAPACITY / 2]), Ok(CAPACITY / 2));
    assert_eq!(p.read(10, m, &mut b[..1]), Ok(1));
    assert_eq!(b[0], 17);
    p.write(10, m, &[b'i'; CAPACITY / 2]).unwrap();
    assert_eq!(p.read(10, m, &mut b[..1]), Ok(1));
    assert_eq!(b[0], 19);
    p.flush(10, s, 0).unwrap();
    assert_eq!(p.read(10, m, &mut b[..1]), Ok(1));
    assert_eq!(b[0], 17);
    assert_eq!(p.read(10, m, &mut b), Err(Errno::Again));
    p.flow(10, s, 1).unwrap();
    assert_eq!(p.read(10, m, &mut b), Ok(CAPACITY));
    assert!(b.iter().all(|&v| v == b'o'));
}

#[test]
fn flow_commands_are_bounded_and_invalid_actions_do_not_mutate() {
    let (mut p, m, s) = pair();
    let mut t = raw(&mut p, s, 1, 0);
    t.cc[8] = 17;
    t.cc[9] = 19;
    p.set_termios(10, s, t, false, false).unwrap();
    p.flow(10, s, 0).unwrap();
    for _ in 0..8 {
        p.flow(10, s, 2).unwrap();
    }
    assert_eq!(p.flow(10, s, 3), Err(Errno::Again));
    assert_eq!(p.flow(10, s, 4), Err(Errno::Inval));
    assert_eq!(p.output_pending(10, s), Ok(8));
    assert_eq!(p.set_termios(10, s, t, false, true), Err(Errno::Again));
    let mut b = [0; 20];
    assert_eq!(p.read(10, m, &mut b), Ok(8));
    assert_eq!(&b[..8], &[19; 8]);
    p.flow(10, s, 3).unwrap();
    assert_eq!(p.read(10, m, &mut b), Ok(1));
    assert_eq!(b[0], 17);
}

#[test]
fn literal_next_and_extensions_are_disabled_with_iexten_clear() {
    let (mut p, m, s) = pair();
    let mut t = Termios::DEFAULT;
    t.local = ICANON;
    t.cc[15] = 22;
    t.cc[14] = 23;
    t.cc[12] = 18;
    t.cc[16] = b'!';
    p.set_termios(10, s, t, false, false).unwrap();
    p.write(10, m, b"\x16\x17\x12!\n").unwrap();
    let mut b = [0; 10];
    assert_eq!(p.read(10, s, &mut b), Ok(5));
    assert_eq!(&b[..5], b"\x16\x17\x12!\n");
}

#[test]
fn reprint_and_printing_erase_have_observable_echo() {
    let (mut p, m, s) = pair();
    let mut t = Termios::DEFAULT;
    t.local = ICANON | IEXTEN | ECHO | ECHOPRT;
    t.cc[12] = 18;
    p.set_termios(10, s, t, false, false).unwrap();
    p.write(10, m, b"ab\x7f\x7fc\x12\n").unwrap();
    let mut b = [0; 80];
    let n = p.read(10, m, &mut b).unwrap();
    assert_eq!(&b[..n], b"ab\\ba/c\x12\r\nc\r\n");
    assert_eq!(p.read(10, s, &mut b), Ok(2));
    assert_eq!(&b[..2], b"c\n");
}

#[test]
fn echoke_erases_the_line_and_utf8_erase_echo_counts_one_cell() {
    let (mut p, m, s) = pair();
    let mut t = Termios::DEFAULT;
    t.local = ICANON | ECHO | ECHOE | ECHOK | ECHOKE;
    t.input = IUTF8;
    p.set_termios(10, s, t, false, false).unwrap();
    p.write(10, m, "é".as_bytes()).unwrap();
    p.write(10, m, b"\x7fab\x15x\n").unwrap();
    let mut b = [0; 80];
    let n = p.read(10, m, &mut b).unwrap();
    assert_eq!(&b[..n], b"\xc3\xa9\x08 \x08ab\x08 \x08\x08 \x08x\r\n");
    assert_eq!(p.read(10, s, &mut b), Ok(2));
    assert_eq!(&b[..2], b"x\n");
}

#[test]
fn long_tab_line_can_be_killed_with_bounded_echo() {
    let (mut p, m, s) = pair();
    let mut t = Termios::DEFAULT;
    t.local = ICANON | ECHO | ECHOE | ECHOK | ECHOKE;
    t.output = 1 | 0x1800;
    p.set_termios(10, s, t, false, false).unwrap();
    assert_eq!(p.write(10, m, &[b'\t'; 511]), Ok(511));
    let mut b = [0; CAPACITY];
    assert_eq!(p.read(10, m, &mut b), Ok(4088));
    assert_eq!(p.write(10, m, &[21]), Ok(1));
    assert_eq!(p.read(10, m, &mut b), Ok(4088));
    assert!(b[..4088].iter().all(|&v| v == 8));
    p.write(10, m, b"ok\n").unwrap();
    assert_eq!(p.read(10, s, &mut b), Ok(3));
    assert_eq!(&b[..3], b"ok\n");
}

#[test]
fn raw_signal_noflsh_preserves_queues_even_when_echo_cannot_fit() {
    for noflush in [false, true] {
        let (mut p, m, s) = pair();
        let mut t = raw(&mut p, s, 1, 0);
        t.local = ISIG | ECHO | if noflush { NOFLSH } else { 0 };
        p.set_termios(10, s, t, false, false).unwrap();
        p.controlling(10, s).unwrap();
        p.write(10, m, b"keep").unwrap();
        let mut b = [0; CAPACITY];
        p.read(10, m, &mut b).unwrap();
        p.write(10, s, &[b'o'; CAPACITY]).unwrap();
        assert_eq!(p.write(10, m, &[3]), Ok(1));
        assert_eq!(p.take_group_signal(), Some((10, 10, 2)));
        if noflush {
            assert_eq!(p.output_pending(10, s), Ok(CAPACITY));
            assert_eq!(p.read(10, s, &mut b), Ok(4));
            assert_eq!(&b[..4], b"keep");
        } else {
            assert_eq!(p.output_pending(10, s), Ok(1));
            assert_eq!(p.read(10, s, &mut b), Err(Errno::Again));
        }
    }
}

#[test]
fn strip_parity_mark_and_cr_mappings_are_ordered() {
    let (mut p, m, s) = pair();
    let mut t = raw(&mut p, s, 1, 0);
    t.input = 0x20 | 0x100 | 0x40;
    p.set_termios(10, s, t, false, false).unwrap();
    p.write(10, m, &[0xc1, b'\r', b'\n']).unwrap();
    let mut b = [0; 20];
    assert_eq!(p.read(10, s, &mut b), Ok(3));
    assert_eq!(&b[..3], b"A\n\r");
    t.input = 8;
    p.set_termios(10, s, t, false, false).unwrap();
    p.write(10, m, &[0xff, b'x']).unwrap();
    assert_eq!(p.read(10, s, &mut b), Ok(3));
    assert_eq!(&b[..3], &[0xff, 0xff, b'x']);
}

#[test]
fn expanded_output_is_atomic_at_ring_boundary_and_raw_disables_all_transforms() {
    let (mut p, m, s) = pair();
    let mut t = raw(&mut p, s, 1, 0);
    t.output = 1 | 4 | 0x1800;
    p.set_termios(10, s, t, false, false).unwrap();
    p.write(10, s, &[b'x'; CAPACITY - 1]).unwrap();
    assert_eq!(p.write(10, s, b"\n"), Err(Errno::Again));
    let mut b = [0; CAPACITY];
    assert_eq!(p.read(10, m, &mut b), Ok(CAPACITY - 1));
    assert!(b[..CAPACITY - 1].iter().all(|&v| v == b'x'));
    p.write(10, s, b"\n").unwrap();
    assert_eq!(p.read(10, m, &mut b), Ok(2));
    assert_eq!(&b[..2], b"\r\n");
    t.output &= !1;
    p.set_termios(10, s, t, false, false).unwrap();
    p.write(10, s, b"\n\t").unwrap();
    assert_eq!(p.read(10, m, &mut b), Ok(2));
    assert_eq!(&b[..2], b"\n\t");
}

#[test]
fn printing_erase_closer_is_included_before_tab_expansion_reservation() {
    let (mut p, m, s) = pair();
    let mut t = Termios::DEFAULT;
    t.local = ICANON | ECHO | ECHOPRT;
    t.output = 1 | 0x1800;
    p.set_termios(10, s, t, false, false).unwrap();
    p.write(10, m, b"abcde\x7f").unwrap(); // column 7: abcde\\e
    let mut b = [0; CAPACITY];
    assert_eq!(p.read(10, m, &mut b), Ok(7));
    // NUL occupies output space without advancing the tracked column.
    p.write(10, s, &[0; CAPACITY - 8]).unwrap();
    assert_eq!(p.write(10, m, b"\t"), Err(Errno::Again));
    assert_eq!(p.output_pending(10, s), Ok(CAPACITY - 8));
    p.read(10, m, &mut b).unwrap();
    assert_eq!(p.write(10, m, b"\t"), Ok(1));
    assert_eq!(p.read(10, m, &mut b), Ok(9));
    assert_eq!(&b[..9], b"/        ");
}

#[test]
fn disabled_flow_characters_and_disabled_ixon_are_regular_input() {
    let (mut p, m, s) = pair();
    let mut t = raw(&mut p, s, 1, 0);
    t.input = IXON;
    t.cc[8] = 0;
    t.cc[9] = 0;
    p.set_termios(10, s, t, false, false).unwrap();
    p.write(10, m, &[0, 17, 19]).unwrap();
    let mut b = [0; 10];
    assert_eq!(p.read(10, s, &mut b), Ok(3));
    assert_eq!(&b[..3], &[0, 17, 19]);
    t.input = 0;
    t.cc[8] = 17;
    t.cc[9] = 19;
    p.set_termios(10, s, t, false, false).unwrap();
    p.write(10, m, &[17, 19]).unwrap();
    assert_eq!(p.read(10, s, &mut b), Ok(2));
    assert_eq!(&b[..2], &[17, 19]);
}

#[test]
fn changing_flow_modes_resumes_output_and_a_stopped_peer() {
    let (mut p, m, s) = pair();
    let mut t = raw(&mut p, s, 1, 0);
    t.input = IXON | IXOFF;
    t.cc[8] = 17;
    t.cc[9] = 19;
    p.set_termios(10, s, t, false, false).unwrap();
    p.write(10, m, &[19]).unwrap();
    p.write(10, s, b"out").unwrap();
    p.write(10, m, &[b'i'; CAPACITY * 3 / 4]).unwrap();
    let mut b = [0; 16];
    assert_eq!(p.read(10, m, &mut b), Ok(1));
    assert_eq!(b[0], 19);
    t.input = 0;
    t.cc[8] = 0;
    t.cc[9] = 0;
    p.set_termios(10, s, t, false, false).unwrap();
    assert_eq!(p.read(10, m, &mut b), Ok(4));
    assert_eq!(&b[..4], &[17, b'o', b'u', b't']);
}

#[test]
fn echonl_is_canonical_only_and_veof_is_a_single_record_event() {
    let (mut p, m, s) = pair();
    let mut t = Termios::DEFAULT;
    t.local = ICANON | 0x40;
    p.set_termios(10, s, t, false, false).unwrap();
    p.write(10, m, b"\n\x04").unwrap();
    let mut b = [0; 20];
    assert_eq!(p.read(10, m, &mut b), Ok(2));
    assert_eq!(&b[..2], b"\r\n");
    assert_eq!(p.read(10, s, &mut b), Ok(1));
    assert_eq!(p.read(10, s, &mut b), Ok(0));
    assert_eq!(p.read(10, s, &mut b), Err(Errno::Again));
    t.local &= !ICANON;
    p.set_termios(10, s, t, false, false).unwrap();
    p.write(10, m, b"\n").unwrap();
    assert_eq!(p.read(10, m, &mut b), Err(Errno::Again));
    assert_eq!(p.read(10, s, &mut b), Ok(1));
}

#[test]
fn literal_next_preserves_cr_before_icrnl_or_igncr_processing() {
    for input in [0x100, 0x80] {
        let (mut p, m, s) = pair();
        let mut t = Termios::DEFAULT;
        t.local = ICANON | IEXTEN;
        t.input = input;
        t.cc[15] = 22;
        p.set_termios(10, s, t, false, false).unwrap();
        p.write(10, m, b"\x16\r\n").unwrap();
        let mut b = [0; 20];
        assert_eq!(p.read(10, s, &mut b), Ok(2));
        assert_eq!(&b[..2], b"\r\n");
    }
}

#[test]
fn signal_characters_resume_ixon_stopped_output_with_and_without_noflsh() {
    for (cc, signal) in [(0, 2), (1, 3), (10, 20)] {
        for noflush in [false, true] {
            let (mut p, m, s) = pair();
            let mut t = Termios::DEFAULT;
            t.input = IXON;
            t.local = ICANON | ISIG | if noflush { NOFLSH } else { 0 };
            t.cc[8] = 17;
            t.cc[9] = 19;
            p.set_termios(10, s, t, false, false).unwrap();
            p.controlling(10, s).unwrap();
            p.write(10, s, b"old").unwrap();
            p.write(10, m, &[19]).unwrap();
            let mut b = [0; 20];
            assert_eq!(p.read(10, m, &mut b), Err(Errno::Again));
            p.write(10, m, &[t.cc[cc]]).unwrap();
            assert_eq!(p.take_group_signal(), Some((10, 10, signal)));
            p.write(10, s, b"new").unwrap();
            let expected: &[u8] = if noflush { b"oldnew" } else { b"new" };
            assert_eq!(p.read(10, m, &mut b), Ok(expected.len()));
            assert_eq!(&b[..expected.len()], expected);
        }
    }
}

#[test]
fn flow_and_signal_characters_precede_cr_lf_mapping_but_literal_next_quotes_them() {
    for (byte, mapping) in [(b'\r', 0x100), (b'\r', 0x80), (b'\n', 0x40)] {
        for (cc, signal) in [(0, 2), (1, 3), (10, 20)] {
            let (mut p, m, s) = pair();
            let mut t = Termios::DEFAULT;
            t.input = mapping;
            t.local = ICANON | ISIG | IEXTEN;
            t.cc[cc] = byte;
            t.cc[15] = 22;
            t.cc[11] = b';';
            p.set_termios(10, s, t, false, false).unwrap();
            p.controlling(10, s).unwrap();
            p.write(10, m, &[byte]).unwrap();
            assert_eq!(p.take_group_signal(), Some((10, 10, signal)));
            p.write(10, m, &[22, byte, b';']).unwrap();
            let mut b = [0; 20];
            assert_eq!(p.read(10, s, &mut b), Ok(2));
            assert_eq!(&b[..2], &[byte, b';']);
            assert_eq!(p.take_group_signal(), None);
        }
        let (mut p, m, s) = pair();
        let mut t = raw(&mut p, s, 1, 0);
        t.input = mapping | IXON;
        t.cc[9] = byte;
        t.cc[8] = 17;
        p.set_termios(10, s, t, false, false).unwrap();
        p.write(10, s, b"queued").unwrap();
        p.write(10, m, &[byte]).unwrap();
        let mut b = [0; 20];
        assert_eq!(p.read(10, m, &mut b), Err(Errno::Again));
        assert_eq!(p.read(10, s, &mut b), Err(Errno::Again));
        p.write(10, m, &[17]).unwrap();
        assert_eq!(p.read(10, m, &mut b), Ok(6));
        assert_eq!(&b[..6], b"queued");
    }
}

#[test]
fn manual_output_stop_is_independent_of_ixon_resumption_paths() {
    for resume in 0..4 {
        let (mut p, m, s) = pair();
        let mut t = Termios::DEFAULT;
        t.input = IXON | IXANY;
        t.local = ICANON | ISIG | NOFLSH;
        t.cc[8] = 17;
        t.cc[9] = 19;
        p.set_termios(10, s, t, false, false).unwrap();
        p.controlling(10, s).unwrap();
        p.write(10, m, &[19]).unwrap();
        p.flow(10, s, 0).unwrap();
        p.write(10, s, b"out").unwrap();
        match resume {
            0 => {
                p.write(10, m, &[17]).unwrap();
            }
            1 => {
                p.write(10, m, b"x").unwrap();
            }
            2 => {
                p.write(10, m, &[3]).unwrap();
            }
            _ => {
                t.input = 0;
                p.set_termios(10, s, t, false, false).unwrap();
            }
        }
        let mut b = [0; 20];
        assert_eq!(p.read(10, m, &mut b), Err(Errno::Again));
        assert_eq!(p.poll(10, m).unwrap() & 1, 0);
        p.flow(10, s, 1).unwrap();
        assert_eq!(p.read(10, m, &mut b), Ok(3));
        assert_eq!(&b[..3], b"out");
    }
}

#[test]
fn parity_mark_duplicates_a_valid_ff_canonical_delimiter() {
    for cc in [11, 16] {
        let (mut p, m, s) = pair();
        let mut t = Termios::DEFAULT;
        t.input = 8;
        t.local = ICANON | IEXTEN;
        t.cc[cc] = 0xff;
        p.set_termios(10, s, t, false, false).unwrap();
        p.write(10, m, &[b'a', 0xff]).unwrap();
        let mut b = [0; 4];
        assert_eq!(p.read(10, s, &mut b), Ok(3));
        assert_eq!(&b[..3], &[b'a', 0xff, 0xff]);
    }
}

#[test]
fn parity_mark_delimiter_has_atomic_space_at_canonical_line_boundary() {
    for cc in [11, 16] {
        let (mut p, m, s) = pair();
        let mut t = Termios::DEFAULT;
        t.input = 8;
        t.local = ICANON | IEXTEN;
        t.cc[cc] = 0xff;
        p.set_termios(10, s, t, false, false).unwrap();
        p.write(10, m, &[b'a'; 510]).unwrap();
        p.write(10, m, &[0xff]).unwrap();
        let mut b = [0; 512];
        assert_eq!(p.read(10, s, &mut b), Ok(512));
        assert_eq!(&b[..510], &[b'a'; 510]);
        assert_eq!(&b[510..], &[0xff, 0xff]);
        p.write(10, m, &[b'b'; 511]).unwrap();
        p.write(10, m, &[0xff]).unwrap();
        assert_eq!(p.read(10, s, &mut b), Err(Errno::TooBig));
        assert_eq!(p.read(10, s, &mut b), Err(Errno::Again));
        p.write(10, m, b"ok\n").unwrap();
        assert_eq!(p.read(10, s, &mut b), Ok(3));
        assert_eq!(&b[..3], b"ok\n");
    }
}

#[test]
fn reprint_is_literal_when_echo_is_disabled() {
    let (mut p, m, s) = pair();
    let mut t = Termios::DEFAULT;
    t.input = 0;
    t.output = 0;
    t.local = ICANON | IEXTEN;
    t.cc[12] = 18;
    p.set_termios(10, s, t, false, false).unwrap();
    p.write(10, m, b"a\x12b\n").unwrap();
    let mut b = [0; 32];
    assert_eq!(p.read(10, s, &mut b), Ok(4));
    assert_eq!(&b[..4], b"a\x12b\n");
    assert_eq!(p.read(10, m, &mut b), Err(Errno::Again));
}

#[test]
fn literal_next_marker_only_echoes_when_echoctl_is_set() {
    for echoctl in [false, true] {
        let (mut p, m, s) = pair();
        let mut t = Termios::DEFAULT;
        t.input = 0;
        t.output = 0;
        t.local = ICANON | IEXTEN | ECHO | if echoctl { ECHOCTL } else { 0 };
        t.cc[15] = 22;
        p.set_termios(10, s, t, false, false).unwrap();
        p.write(10, m, b"a\x16\x04b\n").unwrap();
        let mut b = [0; 32];
        assert_eq!(p.read(10, s, &mut b), Ok(4));
        assert_eq!(&b[..4], b"a\x04b\n");
        let expected: &[u8] = if echoctl { b"a^\x08^Db\n" } else { b"a\x04b\n" };
        assert_eq!(p.read(10, m, &mut b), Ok(expected.len()));
        assert_eq!(&b[..expected.len()], expected);
    }
}

#[test]
fn echoctl_marks_quoted_newlines_without_changing_line_delimiter_echo() {
    let (mut p, m, s) = pair();
    let mut t = Termios::DEFAULT;
    t.input = 0;
    t.output = 0;
    t.local = ICANON | IEXTEN | ECHO | ECHOCTL;
    t.cc[15] = 22;
    p.set_termios(10, s, t, false, false).unwrap();
    p.write(10, m, b"a\x16\nb\n").unwrap();
    let mut b = [0; CAPACITY];
    assert_eq!(p.read(10, s, &mut b), Ok(4));
    assert_eq!(&b[..4], b"a\nb\n");
    assert_eq!(p.read(10, m, &mut b), Ok(7));
    assert_eq!(&b[..7], b"a^\x08^Jb\n");

    // A quoted NL's two-byte caret echo must be reserved before consuming it.
    p.write(10, m, &[22]).unwrap();
    assert_eq!(p.read(10, m, &mut b), Ok(2));
    p.write(10, s, &[b'x'; CAPACITY - 1]).unwrap();
    assert_eq!(p.write(10, m, b"\n"), Err(Errno::Again));
    assert_eq!(p.read(10, m, &mut b), Ok(CAPACITY - 1));
    assert_eq!(p.write(10, m, b"\nz\n"), Ok(3));
    assert_eq!(p.read(10, s, &mut b), Ok(3));
    assert_eq!(&b[..3], b"\nz\n");
    assert_eq!(p.read(10, m, &mut b), Ok(4));
    assert_eq!(&b[..4], b"^Jz\n");

    // In noncanonical input an ordinary NL still receives a raw newline echo.
    t.local &= !ICANON;
    p.set_termios(10, s, t, false, false).unwrap();
    p.write(10, m, b"\n").unwrap();
    assert_eq!(p.read(10, m, &mut b), Ok(1));
    assert_eq!(&b[..1], b"\n");
}

#[test]
fn word_erase_uses_linux_alnum_and_underscore_boundaries() {
    for (input, expected) in [
        (b"foo/bar\x17\n".as_slice(), b"foo/\n".as_slice()),
        (b"foo/bar...  \x17\n", b"foo/\n"),
        (b"a_b12\x17\n", b"\n"),
        (b"foo/bar\x17\x17\n", b"\n"),
    ] {
        let (mut p, m, s) = pair();
        let mut t = Termios::DEFAULT;
        t.input = 0;
        t.output = 0;
        t.local = ICANON | IEXTEN;
        t.cc[14] = 23;
        p.set_termios(10, s, t, false, false).unwrap();
        p.write(10, m, input).unwrap();
        let mut b = [0; 32];
        assert_eq!(p.read(10, s, &mut b), Ok(expected.len()));
        assert_eq!(&b[..expected.len()], expected);
    }
}

#[test]
fn kill_scrub_requires_echok_as_well_as_echoe_and_echoke() {
    for echok in [false, true] {
        let (mut p, m, s) = pair();
        let mut t = Termios::DEFAULT;
        t.input = 0;
        t.output = 0;
        t.local = ICANON | IEXTEN | ECHO | ECHOCTL | ECHOE | ECHOKE | if echok { ECHOK } else { 0 };
        p.set_termios(10, s, t, false, false).unwrap();
        p.write(10, m, b"ab\x15\n").unwrap();
        let mut b = [0; 32];
        assert_eq!(p.read(10, s, &mut b), Ok(1));
        assert_eq!(&b[..1], b"\n");
        let expected: &[u8] = if echok {
            b"ab\x08 \x08\x08 \x08\n"
        } else {
            b"ab^U\n"
        };
        assert_eq!(p.read(10, m, &mut b), Ok(expected.len()));
        assert_eq!(&b[..expected.len()], expected);
    }
}
