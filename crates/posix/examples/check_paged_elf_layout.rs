//! Inspect a real dynamic ELF and prepare its pages with bounded FILE-sized
//! reads. This is host structural evidence, not native FILE or execution proof.

#[cfg(feature = "linux-elf")]
mod check {
    use cyxia_contracts::ImageAbi;
    use cyxia_posix::executable::{PAGE_SIZE, Region, paged};
    use paged::{Identity, ReadError, Source};
    use sha2::{Digest, Sha256};
    use std::fs::{File, Metadata};
    use std::io::Read;
    use std::os::unix::fs::{FileExt, MetadataExt};

    #[derive(Clone, Copy, PartialEq, Eq)]
    struct Stamp(u64, u64, u64, i64, i64, i64, i64);
    impl From<Metadata> for Stamp {
        fn from(m: Metadata) -> Self {
            Self(
                m.dev(),
                m.ino(),
                m.len(),
                m.mtime(),
                m.mtime_nsec(),
                m.ctime(),
                m.ctime_nsec(),
            )
        }
    }

    struct Input {
        file: File,
        identity: Identity,
        stamp: Stamp,
        reads: u64,
        read_bytes: u64,
    }
    impl Input {
        fn open(path: &str) -> Result<Self, String> {
            let mut file = File::open(path).map_err(|e| format!("{path}: {e}"))?;
            let metadata = file.metadata().map_err(|e| e.to_string())?;
            if !metadata.is_file() {
                return Err("a regular ELF file is required".into());
            }
            let bytes = metadata.len();
            let stamp = Stamp::from(metadata);
            let mut hash = Sha256::new();
            let mut buffer = [0; 64 * 1024];
            loop {
                let n = file.read(&mut buffer).map_err(|e| e.to_string())?;
                if n == 0 {
                    break;
                }
                hash.update(&buffer[..n]);
            }
            if file.metadata().map(Stamp::from).ok() != Some(stamp) {
                return Err("file changed during content hashing".into());
            }
            Ok(Self {
                file,
                identity: Identity {
                    digest: hash.finalize().into(),
                    generation: 1,
                    bytes,
                },
                stamp,
                reads: 0,
                read_bytes: 0,
            })
        }
    }
    impl Source for Input {
        fn identity(&self) -> Identity {
            if self.file.metadata().map(Stamp::from).ok() == Some(self.stamp) {
                self.identity
            } else {
                Identity {
                    generation: 0,
                    ..self.identity
                }
            }
        }
        fn read_exact_at(&mut self, offset: u64, out: &mut [u8]) -> Result<(), ReadError> {
            if out.len() > paged::READ_BYTES || self.identity() != self.identity {
                return Err(ReadError::Denied);
            }
            self.file
                .read_exact_at(out, offset)
                .map_err(|_| ReadError::Io)?;
            self.reads += 1;
            self.read_bytes += out.len() as u64;
            Ok(())
        }
    }

    pub fn run() -> Result<(), String> {
        let args: Vec<_> = std::env::args().skip(1).collect();
        let [role, path] = args.as_slice() else {
            return Err(
                "usage: check_paged_elf_layout <executable|interpreter> <AArch64 ELF>".into(),
            );
        };
        let mut source = Input::open(path)?;
        let window = Region {
            address: 4 << 30,
            size: 12 << 30,
        };
        let plan = match role.as_str() {
            "executable" => {
                paged::parse_dynamic_executable(&mut source, ImageAbi::Aarch64, window, 4 << 30)
            }
            "interpreter" => {
                paged::parse_interpreter(&mut source, ImageAbi::Aarch64, window, 8 << 30)
            }
            _ => return Err("role must be executable or interpreter".into()),
        }
        .map_err(|error| format!("layout: {error:?}"))?;
        let metadata_reads = source.reads;
        let mut staging = [0; PAGE_SIZE as usize];
        let mut hash = Sha256::new();
        let mut pages = 0;
        for page in plan.pages() {
            let mut copy = plan
                .begin_page(page.address, &mut staging)
                .map_err(|e| format!("page plan: {e:?}"))?;
            while copy
                .step(&mut source)
                .map_err(|e| format!("page read: {e:?}"))?
                .is_none()
            {}
            drop(copy);
            hash.update(page.address.to_le_bytes());
            hash.update(staging);
            pages += 1;
        }
        let digest = source
            .identity
            .digest
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        println!(
            "path={path}\nrole={role}\nfile_bytes={}\nsha256={digest}",
            source.identity.bytes
        );
        println!(
            "entry={:#x}\nphdr={:#x}\nphnum={}\nload_pages={pages}",
            plan.entry(),
            plan.phdr_address(),
            plan.phnum()
        );
        if let Some(path) = plan.interpreter_path() {
            println!("requested_interpreter={}", path.escape_ascii());
        }
        println!(
            "metadata_bytes={}\nmetadata_reads={metadata_reads}\npage_reads={}\nmax_read_bytes={}",
            plan.metadata_bytes(),
            source.reads - metadata_reads,
            paged::READ_BYTES
        );
        println!(
            "staged_pages_sha256={:x}\nproof_class=HOST_STRUCTURE\nnative_file_read=NOT_RUN\nguest_execution=NOT_RUN",
            hash.finalize()
        );
        Ok(())
    }
}

fn main() {
    #[cfg(feature = "linux-elf")]
    if let Err(error) = check::run() {
        eprintln!("{error}");
        std::process::exit(1);
    }
    #[cfg(not(feature = "linux-elf"))]
    {
        eprintln!("check_paged_elf_layout requires --features linux-elf");
        std::process::exit(1);
    }
}
