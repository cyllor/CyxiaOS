use cyxia_kernel_core::{
    security::{
        syscall::Syscall,
        syscall_v3::{decode_aarch64_authorized_svc_v3, preflight_errno, read_clock_result},
    },
    time::ClockError,
};

fn bytes<const N: usize>(hex: &str) -> [u8; N] {
    assert_eq!(hex.len(), N * 2);
    core::array::from_fn(|index| u8::from_str_radix(&hex[index * 2..index * 2 + 2], 16).unwrap())
}

#[test]
fn production_decoder_and_clock_result_match_legacy_register_vectors() {
    let rows = include_str!("../../../tools/fixtures/v0302-g1-read-clock-v3.tsv");
    let mut count = 0;
    for row in rows.lines().filter(|row| !row.starts_with('#')) {
        let columns: [&str; 10] = row.split('\t').collect::<Vec<_>>().try_into().unwrap();
        let [
            name,
            abi,
            esr,
            x8,
            args,
            ticks,
            frequency,
            admitted,
            verdict,
            x0,
        ] = columns;
        let mut regs = core::array::from_fn(|index| u64::MAX - index as u64);
        for (reg, word) in regs[..6].iter_mut().zip(bytes::<48>(args).chunks_exact(8)) {
            *reg = u64::from_le_bytes(word.try_into().unwrap());
        }
        regs[8] = u64::from_str_radix(x8, 16).unwrap();
        let decoded = decode_aarch64_authorized_svc_v3(
            abi.parse().unwrap(),
            u64::from_str_radix(esr, 16).unwrap(),
            &regs,
            |operation, _| {
                assert_eq!(operation, Syscall::Clock, "{name}");
                admitted == "1"
            },
        );
        match verdict {
            "return" | "clock-invalid" | "clock-overflow" => {
                let call = decoded.unwrap();
                assert_eq!(call.operation, Syscall::Clock, "{name}");
                assert_eq!(call.args, [0; 6], "{name}");
                let result = read_clock_result(ticks.parse().unwrap(), frequency.parse().unwrap());
                match verdict {
                    "return" => assert_eq!(result.unwrap().to_le_bytes(), bytes::<8>(x0), "{name}"),
                    "clock-invalid" => assert_eq!(result, Err(ClockError::Invalid), "{name}"),
                    "clock-overflow" => assert_eq!(result, Err(ClockError::Overflow), "{name}"),
                    _ => unreachable!(),
                }
            }
            "auth" | "format" => {
                assert_eq!(
                    preflight_errno(decoded.unwrap_err()).to_le_bytes(),
                    bytes::<8>(x0),
                    "{name}"
                );
            }
            _ => panic!("unknown verdict in {name}"),
        }
        count += 1;
    }
    assert_eq!(count, 20);
}
