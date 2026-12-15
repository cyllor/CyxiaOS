//! The signed Wayland directory selects one V8 startup file and its descriptor
//! names. A child's command line cannot switch between the two formats.
use super::Result;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Snapshot {
    Default,
    Context,
}

impl Snapshot {
    pub(super) fn path(self) -> &'static [u8] {
        match self {
            Self::Default => b"/app/out/CyxiaOSArm64/snapshot_blob.bin",
            Self::Context => b"/app/out/CyxiaOSArm64/v8_context_snapshot.bin",
        }
    }

    pub(super) fn select<'a>(assets: impl IntoIterator<Item = (&'a [u8], u64)>) -> Result<Self> {
        let mut selected = None;
        for (path, size) in assets {
            let Some(kind) = [Self::Default, Self::Context]
                .into_iter()
                .find(|kind| kind.path() == path)
            else {
                continue;
            };
            if size == 0 || selected.is_some() {
                return Err(-13);
            }
            selected = Some(kind);
        }
        selected.ok_or(-13)
    }

    pub(super) fn shared_files(self, role: u64) -> Option<&'static [u8]> {
        match (self, role) {
            (Self::Default, 2) => Some(b"v8_snapshot_data:100"),
            (Self::Context, 2) => Some(b"v8_context_snapshot_data:100"),
            (Self::Default, 3) => Some(b"network_parent_dirs_pipe:100,v8_snapshot_data:101"),
            (Self::Context, 3) => Some(b"network_parent_dirs_pipe:100,v8_context_snapshot_data:101"),
            _ => None,
        }
    }
}
