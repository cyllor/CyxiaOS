//! Canonical switches checked in addition to the parent identity and OFDs.
use super::{Result, Snapshot, owner};
#[cfg(feature = "v0303-browser-wayland-chrome-selftest")]
use super::report;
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
fn allowed(role: u64, snapshot: Snapshot, key: &[u8], val: Option<&[u8]>) -> bool {
    match (key, val) {
        (b"type", Some(b"gpu-process")) => role == 4,
        (b"type", Some(b"utility")) => role == 3,
        (b"utility-sub-type", Some(b"network.mojom.NetworkService"))
        | (b"service-sandbox-type", Some(b"network")) => role == 3,
        #[cfg(feature = "v0303-browser-wayland-chrome-selftest")]
        (b"utility-sub-type",Some(b"storage.mojom.StorageService"))
        | (b"service-sandbox-type", Some(b"utility" | b"none")) => role == 3,
        (b"shared-files", Some(files)) => snapshot.shared_files(role) == Some(files),
        (b"ozone-platform", Some(b"wayland")) => true,
        (b"shared-files", None) => role == 4,
        (b"lang", Some(b"en-US")) | (b"variations-seed-version", None) => true,
        (b"enable-features", Some(b"NetworkServiceSandbox")) => true,
        (b"disable-features", Some(b"ConditionallySkipGpuChannelFlush")) => true,
        #[cfg(feature = "v0303-browser-wayland-chrome-selftest")]
        #[cfg(not(feature = "fusion-chromium-internet"))]
        (b"enable-features", Some(b"NetworkServiceInProcess2,NetworkServiceSandbox,OmniboxAimPopupDeferCreation,OmniboxWebUIPopupDeferCreation"))=>true,
        #[cfg(feature = "fusion-chromium-internet")]
        (b"enable-features", Some(b"NetworkServiceInProcess2,NetworkServiceSandbox,OmniboxAimPopupDeferCreation,OmniboxWebUIPopupDeferCreation,V8Flag_regexp_interpret_all"))=>true,
        #[cfg(feature = "v0303-browser-wayland-chrome-selftest")]
        #[cfg(not(feature = "fusion-chromium-internet"))]
        (b"disable-features", Some(b"AudioServiceOutOfProcess,ConditionallySkipGpuChannelFlush,PassHistogramSharedMemoryOnLaunch,PreloadTopChromeWebUI,SpareRendererForSitePerProcess"))=>true,
        #[cfg(feature = "fusion-chromium-internet")]
        (b"disable-features", Some(b"AudioServiceOutOfProcess,ConditionallySkipGpuChannelFlush,PassHistogramSharedMemoryOnLaunch,PreloadTopChromeWebUI,SpareRendererForSitePerProcess,V8Maglev,V8MemoryReducer,V8OptimizeJavascript,V8Sparkplug,V8Turbofan"))=>true,
        #[cfg(feature = "fusion-chromium-internet")]
        (b"disable-extensions" | b"ntp-process", None) => role == 2,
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
        // TEST-ONLY T14: Chrome 158's TopChromeWebUI renderer (toolbar) adds it.
        #[cfg(feature = "v0303-browser-wayland-chrome-selftest")]
        (b"top-chrome-webui" | b"disallow-v8-feature-flag-overrides", None) => role == 2,
        // TEST-ONLY T14: switches Chrome's embedder appends (content_shell did
        // not). `--enable-crash-reporter=,` and `--change-stack-guard-on-fork`
        // come from ChromeContentBrowserClient::AppendExtraCommandLineSwitches;
        // the crashpad handler itself is not launched in this trial.
        #[cfg(feature = "v0303-browser-wayland-chrome-selftest")]
        (b"enable-crash-reporter", Some(b",")) => true,
        #[cfg(feature = "v0303-browser-wayland-chrome-selftest")]
        (b"change-stack-guard-on-fork", Some(b"enable" | b"enabled")) => true,
        #[cfg(feature = "v0303-browser-wayland-chrome-selftest")]
        (b"no-first-run" | b"no-default-browser-check", None) => true,
        #[cfg(feature = "v0303-browser-wayland-chrome-selftest")]
        (b"disable-gpu-shader-disk-cache", None) => role == 4,
        #[cfg(feature = "v0303-browser-wayland-chrome-selftest")]
        (b"disable-threaded-compositing", None) => role == 2,
        #[cfg(feature = "v0303-browser-wayland-chrome-selftest")]
        (b"disable-video-capture-use-gpu-memory-buffer", None) => role == 2,
        #[cfg(feature = "v0303-browser-wayland-chrome-selftest")]
        (b"disable-crashpad-for-testing", None) => true,
        // Chrome's histogram shared-memory descriptor (key 4): GPU 256 KiB,
        // NetworkService 512 KiB. V5 does not grant the extra fd, so the
        // validated switch is stripped from the child argv (see below).
        #[cfg(feature = "v0303-browser-wayland-chrome-selftest")]
        (b"no-sandbox", None) => true,
        #[cfg(feature = "v0303-browser-wayland-chrome-selftest")]
        (b"disable-gpu-sandbox", None) => true,
        #[cfg(feature = "v0303-browser-wayland-chrome-selftest")]
        (b"user-data-dir", Some(b"/tmp/.config/chromium")) => role == 3 || role == 4,
        #[cfg(feature = "v0303-browser-wayland-chrome-selftest")]
        (b"metrics-shmem-handle", Some(v)) => {
            (role == 4 && inherited(v, b"4", b"262144"))
                || (role == 3 && inherited(v, b"4", b"524288"))
        }
        _ => false,
    }
}
pub(in super::super) fn arguments<'a>(
    plan: &owner::ExecPlan<'a>,
    snapshot: Snapshot,
    out: &mut [&'a [u8]],
) -> Result<usize> {
    let mut parts = plan
        .arguments
        .strip_suffix(&[0])
        .ok_or(-22i64)?
        .split(|&b| b == 0);
    #[cfg(feature = "v0303-browser-wayland-chrome-selftest")]
    let image = b"/app/out/CyxiaOSArm64/chrome";
    #[cfg(not(feature = "v0303-browser-wayland-chrome-selftest"))]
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
        let accepted = allowed(plan.role, snapshot, key, fields.next())
            && !out[1..used]
                .iter()
                .any(|other| other[2..].split(|&b| b == b'=').next() == Some(key));
        if !accepted {
            // TEST-ONLY diagnostic: name the refused switch (first 8 bytes) so
            // a Chrome child argv mismatch can be diagnosed from the console.
            #[cfg(feature = "v0303-browser-wayland-chrome-selftest")]
            {
                let mut tag = [0u8; 8];
                let n = key.len().min(8);
                tag[..n].copy_from_slice(&key[..n]);
                report("V5_ARG_REFUSED", plan.role, u64::from_le_bytes(tag), key.len() as u64);
            }
            return Err(-13);
        }
        #[cfg(feature = "v0303-browser-wayland-chrome-selftest")]
        if key == b"metrics-shmem-handle" {
            // V5 did not inherit the extra histogram-shmem descriptor at
            // fd 7. Chrome returns early without the switch, so omit it from
            // the child argv instead of letting it fail GlobalDescriptors.
            continue;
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
    #[cfg(feature = "v0303-browser-wayland-chrome-selftest")]
    if plan.role == 3 || plan.role == 4 {
        // TEST-ONLY T14: Chrome's GPU/NetworkService fail to resolve
        // DIR_USER_DATA before the path provider is usable in V5. Give them
        // the same explicit path the browser uses so OverrideAndCreateIfNeeded
        // creates it in the child's /tmp scratch (mkdir is supported).
        *out.get_mut(used).ok_or(-7i64)? = b"--user-data-dir=/tmp/.config/chromium";
        used += 1;
        // Children do not get the browser's crashpad-off switch through
        // Chrome's own command-line copying; add it so crashpad init is skipped
        // in GPU/NetworkService as well (V5 has no fork for the handler).
        *out.get_mut(used).ok_or(-7i64)? = b"--disable-crashpad-for-testing";
        used += 1;
    }
    Ok(used)
}
