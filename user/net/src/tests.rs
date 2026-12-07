extern crate std;
use super::*;
use std::vec::Vec;

fn all_requests() -> Vec<Request> {
    std::vec![
        Request::socket(AF_INET, SOCK_STREAM),
        Request::bind(3, 7070),
        Request::listen(3),
        Request::connect(4, [10, 0, 2, 2], 5555),
        Request::accept(3),
        Request::send(4, 1200),
        Request::recv(4, MAX_PAYLOAD as u32),
        Request::shutdown_write(4),
        Request::close(4),
        Request::getconfig(),
        Request::log(17),
        Request::exit(2),
    ]
}

#[test]
fn request_wire_roundtrip() {
    assert_eq!(REQUEST_WORDS, 5);
    let ops: Vec<u32> = all_requests().iter().map(|r| r.op).collect();
    assert_eq!(ops, [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 0x20, 0x21]);
    for request in all_requests() {
        let (words, op) = request.encode();
        assert_eq!(words.len(), REQUEST_WORDS);
        assert_eq!(words[4], 0, "reserved register stays zero");
        assert_eq!(Request::decode(words, op), Some(request));
    }
    let (words, op) = Request::connect(4, [10, 0, 2, 2], 5555).encode();
    assert_eq!(words, [4, 0x0a00_0202, 5555, 0, 0]);
    assert_eq!(op, 4);
}

#[test]
fn decode_rejects_malformed_requests() {
    let (words, _) = Request::close(1).encode();
    assert_eq!(Request::decode(words, 0), None);
    assert_eq!(Request::decode(words, 11), None);
    let mut reserved = words;
    reserved[4] = 1;
    assert_eq!(Request::decode(reserved, 9), None);
    let mut wide_fd = words;
    wide_fd[0] = 1 << 32;
    assert_eq!(Request::decode(wide_fd, 9), None);
    let (mut big, op) = Request::send(1, 1).encode();
    big[3] = MAX_PAYLOAD as u64 + 1;
    assert_eq!(Request::decode(big, op), None);
}

#[test]
fn status_roundtrip() {
    for value in [0u64, 1, 4096, i64::MAX as u64] {
        assert_eq!(decode_status(encode_status(Ok(value))), Ok(value));
    }
    for errno in [1, 13, 93, 97, 101, 105] {
        assert_eq!(decode_status(encode_status(Err(errno))), Err(errno));
    }
}

#[test]
fn invalid_error_words_do_not_become_valid_errno() {
    let out_of_range = -(i64::from(i32::MAX)) - 1;
    for word in [out_of_range as u64, i64::MIN as u64] {
        assert_eq!(decode_status(word), Err(EIO));
    }
}

#[test]
fn config_view_roundtrip_has_fixed_length() {
    let view = NetConfigView {
        address_mode: ADDRESS_MODE_DHCP,
        dhcp_state: DHCP_ASSIGNED,
        ipv4: [10, 0, 2, 15],
        prefix_len: 24,
        gateway: [10, 0, 2, 2],
        active_limit: 16,
    };
    let bytes = view.to_bytes();
    assert_eq!(bytes.len(), CONFIG_VIEW_LEN);
    assert_eq!(NetConfigView::from_bytes(&bytes), Some(view));
    let mut bad = bytes;
    bad[0] = 2;
    assert_eq!(NetConfigView::from_bytes(&bad), None);
}

#[test]
fn command_roundtrip_has_fixed_length() {
    let command = Command {
        kind: CMD_ECHO,
        ip: [10, 0, 2, 2],
        port: 5555,
        count: 2,
    };
    let bytes = command.to_bytes();
    assert_eq!(bytes.len(), COMMAND_LEN);
    assert_eq!(Command::from_bytes(&bytes), Some(command));
    assert_eq!(Command::from_bytes(&[0; COMMAND_LEN]), None);
}

fn show(view: NetConfigView) -> std::string::String {
    let mut out = [0u8; 160];
    let n = format_show(&view, &mut out);
    std::string::String::from_utf8(out[..n].to_vec()).unwrap()
}

#[test]
fn show_formats_static_config() {
    let text = show(NetConfigView {
        address_mode: ADDRESS_MODE_STATIC,
        dhcp_state: DHCP_NOT_APPLICABLE,
        ipv4: [10, 0, 2, 15],
        prefix_len: 24,
        gateway: [10, 0, 2, 2],
        active_limit: 16,
    });
    assert_eq!(
        text,
        "netconfig: mode=static ipv4=10.0.2.15/24 gateway=10.0.2.2\n"
    );
}

#[test]
fn show_formats_dhcp_pending_and_assigned() {
    let pending = NetConfigView {
        address_mode: ADDRESS_MODE_DHCP,
        dhcp_state: DHCP_PENDING,
        ipv4: [0; 4],
        prefix_len: 0,
        gateway: [0; 4],
        active_limit: 16,
    };
    assert_eq!(
        show(pending),
        "netconfig: mode=dhcp dhcp=pending ipv4=0.0.0.0/0 gateway=0.0.0.0\n"
    );
    let assigned = NetConfigView {
        dhcp_state: DHCP_ASSIGNED,
        ipv4: [10, 0, 2, 15],
        prefix_len: 24,
        gateway: [10, 0, 2, 2],
        ..pending
    };
    assert_eq!(
        show(assigned),
        "netconfig: mode=dhcp dhcp=assigned ipv4=10.0.2.15/24 gateway=10.0.2.2\n"
    );
    let failed = NetConfigView {
        dhcp_state: DHCP_FAILED,
        ..pending
    };
    assert_eq!(
        show(failed),
        "netconfig: mode=dhcp dhcp=failed ipv4=0.0.0.0/0 gateway=0.0.0.0\n"
    );
}

#[test]
fn set_refusal_names_the_build_input() {
    assert!(SET_REFUSAL.starts_with(b"netconfig: set refused:"));
    assert!(SET_REFUSAL.ends_with(b"\n"));
    let text = core::str::from_utf8(SET_REFUSAL).unwrap();
    assert!(text.contains("read-only") && text.contains("host profile"));
    assert!(!text.contains("signed"));
}

#[test]
fn line_writer_truncates_without_overflow() {
    let mut out = [0u8; 8];
    let mut line = Line::new(&mut out);
    line.text(b"abcdef").num(123456);
    assert_eq!(line.len(), 8);
    assert_eq!(&out, b"abcdef12");
}
