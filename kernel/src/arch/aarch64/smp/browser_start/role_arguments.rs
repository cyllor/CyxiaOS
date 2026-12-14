//! Canonical switches checked in addition to the parent identity and OFDs.
use super::{Result, owner};
fn decimal(b: &[u8]) -> bool {
    !b.is_empty()
        && b.len() <= 20
        && b.iter().all(u8::is_ascii_digit)
        && b.iter()
            .try_fold(0u64, |v, &d| {
                v.checked_mul(10)?.checked_add(u64::from(d - b'0'))
            })
            .is_some()
}
fn inherited(value: &[u8], key: &[u8], size: &[u8]) -> bool {
    let mut words = value.split(|&b| b == b',');
    words.next() == Some(key)
        && words.next() == Some(b"i")
        && words.next().is_some_and(decimal)
        && words.next().is_some_and(decimal)
        && words.next() == Some(size)
        && words.next().is_none()
}
fn allowed(role: u64, key: &[u8], val: Option<&[u8]>) -> bool {
    match (key, val) {
        (b"type", Some(b"gpu-process")) => role == 4,
        (b"type", Some(b"utility")) => role == 3,
        (b"utility-sub-type", Some(b"network.mojom.NetworkService"))
        | (b"service-sandbox-type", Some(b"network")) => role == 3,
        (b"shared-files", Some(b"v8_snapshot_data:100")) => role == 2,
        (b"shared-files", Some(b"network_parent_dirs_pipe:100,v8_snapshot_data:101")) => role == 3,
        (b"ozone-platform", Some(b"wayland")) => true,
        (b"shared-files", None) => role == 4,
        (b"lang", Some(b"en-US")) | (b"variations-seed-version", None) => true,
        (b"enable-features", Some(b"NetworkServiceSandbox")) => true,
        (b"disable-features", Some(b"ConditionallySkipGpuChannelFlush")) => true,
        (b"gpu-recent-crash-count", Some(b"0")) => role == 4,
        (b"gpu-preferences", Some(v)) => {
            role == 4
                && !v.is_empty()
                && v.len() <= 1024
                && v.len() % 4 == 0
                && v.iter()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
        }
        (b"use-gl", Some(b"disabled")) => role == 4,
        (b"disable-gpu-compositing", None) => role == 2,
        (b"field-trial-handle", Some(v)) => inherited(v, b"3", b"262144"),
        (b"pseudonymization-salt-handle", Some(v)) => inherited(v, b"7", b"4"),
        (b"trace-process-track-uuid", Some(v)) => decimal(v),
        (b"type", Some(b"renderer")) => role == 2,
        (b"gpu-client-id" | b"gpu-channel-request-start-time-ticks", Some(v)) => {
            role == 2 && decimal(v)
        }
        (
            b"renderer-client-id"
            | b"num-raster-threads"
            | b"time-ticks-at-unix-epoch"
            | b"launch-time-ticks",
            Some(v),
        ) => role == 2 && decimal(v.strip_prefix(b"-").unwrap_or(v)),
        (b"enable-main-frame-before-activation" | b"enable-zero-copy", None) => role == 2,
        _ => false,
    }
}
pub(in super::super) fn arguments<'a>(
    plan: &owner::ExecPlan<'a>,
    out: &mut [&'a [u8]],
) -> Result<usize> {
    let mut parts = plan
        .arguments
        .strip_suffix(&[0])
        .ok_or(-22i64)?
        .split(|&b| b == 0);
    let image = b"/app/out/CyxiaOSArm64/content_shell";
    let exe = parts.next().ok_or(-13i64)?;
    if exe != image && exe != b"/proc/self/exe" {
        return Err(-13);
    }
    // /proc/self/exe resolves only to the same authenticated entry.
    *out.first_mut().ok_or(-7i64)? = image;
    let mut used = 1;
    for arg in parts {
        let raw = arg.strip_prefix(b"--").ok_or(-13i64)?;
        let mut fields = raw.splitn(2, |&b| b == b'=');
        let key = fields.next().ok_or(-13i64)?;
        if !allowed(plan.role, key, fields.next())
            || out[1..used]
                .iter()
                .any(|other| other[2..].split(|&b| b == b'=').next() == Some(key))
        {
            return Err(-13);
        }
        *out.get_mut(used).ok_or(-7i64)? = arg;
        used += 1;
    }
    let args = &out[1..used];
    let has = |switch: &[u8]| args.iter().any(|a| a.starts_with(switch));
    if !has(b"--type=")
        || !has(b"--field-trial-handle=")
        || !has(b"--pseudonymization-salt-handle=")
        || !(match plan.role {
            2 => has(b"--renderer-client-id=") && has(b"--shared-files="),
            3 => {
                has(b"--utility-sub-type=")
                    && has(b"--service-sandbox-type=")
                    && has(b"--shared-files=")
            }
            4 => {
                has(b"--ozone-platform=")
                    && has(b"--gpu-preferences=")
                    && args.contains(&b"--use-gl=disabled".as_slice())
                    && args.contains(&b"--shared-files".as_slice())
            }
            _ => false,
        })
    {
        return Err(-13);
    }
    Ok(used)
}
