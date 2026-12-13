//! Host-only full page preparation for tools/chromium_segmented_runtime.py.
//! Never maps or executes input bytes. Each extent is checked against its own
//! identity and the independently pinned logical identity before and after use.

#[cfg(feature = "linux-elf")]
mod check {
    use cyxia_posix::{
        ImageAbi,
        executable::{
            Region,
            paged::{
                self, AsyncSource, Identity, ReadError, ReadStatus,
                segmented::{EXTENT_BYTES, MAX_EXTENTS, Segmented},
            },
        },
    };
    use sha2::{Digest, Sha256};
    use std::{
        fs::File,
        io::{self, BufRead, Read, Seek, SeekFrom},
        path::Path,
    };

    struct Part {
        handle: File,
        id: Identity,
    }

    impl AsyncSource for Part {
        fn identity(&self) -> Identity {
            self.id
        }
        fn poll_read_exact_at(
            &mut self,
            offset: u64,
            target: &mut [u8],
        ) -> Result<ReadStatus, ReadError> {
            self.handle
                .seek(SeekFrom::Start(offset))
                .and_then(|_| self.handle.read_exact(target))
                .map_err(|_| ReadError::Io)?;
            Ok(ReadStatus::Complete)
        }
    }

    fn digest(key: &str) -> Result<[u8; 32], String> {
        if key.len() != 64 || !key.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("digest".into());
        }
        let mut out = [0; 32];
        for (n, byte) in out.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&key[n * 2..n * 2 + 2], 16).map_err(|e| e.to_string())?;
        }
        Ok(out)
    }
    fn verify(parts: &mut [Part], logical: Identity) -> Result<(), String> {
        let mut scratch = [0; 65536];
        let mut full = Sha256::new();
        for part in parts {
            let mut left = part.id.bytes;
            part.handle.rewind().map_err(|e| e.to_string())?;
            let mut sha = Sha256::new();
            while left > 0 {
                let n = left.min(scratch.len() as u64) as usize;
                part.handle
                    .read_exact(&mut scratch[..n])
                    .map_err(|e| e.to_string())?;
                full.update(&scratch[..n]);
                sha.update(&scratch[..n]);
                left -= n as u64;
            }
            if part
                .handle
                .read(&mut scratch[..1])
                .map_err(|e| e.to_string())?
                != 0
                || sha.finalize()[..] != part.id.digest
            {
                return Err("extent changed".into());
            }
        }
        if full.finalize()[..] != logical.digest {
            return Err("object changed".into());
        }
        Ok(())
    }

    fn check(root: &Path, line: &str, cursor: &mut u64) -> Result<String, String> {
        let fields: Vec<_> = line.split_ascii_whitespace().collect();
        let [role, length, key, names @ ..] = fields.as_slice() else {
            return Err("fields".into());
        };
        let bytes = length.parse::<u64>().map_err(|e| e.to_string())?;
        if names.is_empty()
            || names.len() > MAX_EXTENTS
            || bytes.div_ceil(EXTENT_BYTES) != names.len() as u64
        {
            return Err("extent count".into());
        }
        let id = Identity {
            bytes,
            digest: digest(key)?,
            generation: 1,
        };
        let mut parts = Vec::new();
        for (i, name) in names.iter().enumerate() {
            let part = Identity {
                digest: digest(name)?,
                generation: 1,
                bytes: (bytes - i as u64 * EXTENT_BYTES).min(EXTENT_BYTES),
            };
            let handle = File::open(root.join(name)).map_err(|e| e.to_string())?;
            parts.push(Part { handle, id: part });
        }
        verify(&mut parts, id)?;
        let expected: Vec<_> = parts.iter().map(|p| p.id).collect();
        let mut source = Segmented::new(id, &expected, &mut parts).map_err(|e| format!("{e:?}"))?;
        let bias = *cursor;
        let window = Region {
            address: bias,
            size: (352u64 << 30).checked_sub(bias).ok_or("image window")?,
        };
        let abi = ImageAbi::Aarch64;
        let mut metadata: paged::MetadataRead<Region> = match *role {
            "executable" => paged::MetadataRead::executable(id, abi, window, bias),
            "interpreter" => paged::MetadataRead::interpreter(id, abi, window, bias),
            "library" => paged::MetadataRead::library(id, abi, window, bias),
            _ => return Err("role".into()),
        };
        let plan = loop {
            if let Some(plan) = metadata
                .poll(&mut source)
                .map_err(|e| format!("metadata {e:?}"))?
            {
                break plan;
            }
        };
        let end = plan
            .loads()
            .map(|l| l.address + l.memory_size)
            .max()
            .ok_or("empty load")?;
        let mut pages = 0;
        let mut sha = Sha256::new();
        for page in plan.pages() {
            let mut read = paged::OwnedPageRead::new(&plan, page.address)
                .map_err(|e| format!("page {e:?}"))?;
            while read
                .poll_step(&mut source)
                .map_err(|e| format!("page read {e:?}"))?
                .is_none()
            {}
            sha.update((page.address - bias).to_le_bytes());
            sha.update(read.prepared_bytes().ok_or("no bytes")?);
            pages += 1;
        }
        verify(&mut parts, id)?;
        *cursor = (end + 65536).next_multiple_of(2 << 20);
        Ok(format!("ok {key} {pages} {:x}", sha.finalize()))
    }

    pub fn run() {
        let root = std::env::args_os().nth(1).expect("extent directory");
        let mut cursor = 336u64 << 30;
        for line in io::stdin().lock().lines() {
            match check(Path::new(&root), &line.expect("object"), &mut cursor) {
                Ok(data) => println!("{data}"),
                Err(error) => println!("failed {error}"),
            }
        }
    }
}

#[cfg(feature = "linux-elf")]
fn main() {
    check::run()
}
#[cfg(not(feature = "linux-elf"))]
fn main() {
    panic!("enable linux-elf")
}
