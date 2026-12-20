//! Host structural check of the exact dynamic SDK bundle, not native FILE or
//! execution evidence. Uses the same pure initial-stack helper as the kernel.

#[cfg(feature = "linux-elf")]
#[path = "../../../kernel/src/arch/aarch64/production/signed_business/task_services/dynamic_image.rs"]
mod dynamic_image;

#[cfg(feature = "linux-elf")]
fn run() -> Result<(), String> {
    use cyxia_posix::{
        ImageAbi,
        executable::{Region, paged},
    };
    use paged::{AsyncSource, Identity, ReadError, ReadStatus};
    use sha2::{Digest, Sha256};
    struct Source<'a> {
        data: &'a [u8],
        identity: Identity,
        pending: Option<(u64, usize)>,
        reads: usize,
    }
    impl AsyncSource for Source<'_> {
        fn identity(&self) -> Identity {
            self.identity
        }
        fn poll_read_exact_at(
            &mut self,
            offset: u64,
            out: &mut [u8],
        ) -> Result<ReadStatus, ReadError> {
            if out.len() > paged::READ_BYTES {
                return Err(ReadError::Denied);
            }
            let request = (offset, out.len());
            if let Some(pending) = self.pending {
                if pending != request {
                    return Err(ReadError::Denied);
                }
                let start = usize::try_from(offset).map_err(|_| ReadError::Io)?;
                let end = start.checked_add(out.len()).ok_or(ReadError::Io)?;
                let bytes = self.data.get(start..end).ok_or(ReadError::Io)?;
                out.copy_from_slice(bytes);
                self.pending = None;
                self.reads += 1;
                Ok(ReadStatus::Complete)
            } else {
                self.pending = Some(request);
                Ok(ReadStatus::Pending)
            }
        }
    }
    fn word(raw: &[u8], offset: usize) -> u64 {
        u64::from_le_bytes(raw[offset..offset + 8].try_into().unwrap())
    }
    let args: Vec<_> = std::env::args().skip(1).collect();
    let [manifest_path, bundle_path] = args.as_slice() else {
        return Err(
            "usage: check_async_runtime <dynamic-sdk-manifest.bin> <sdk-runtime.bundle>".into(),
        );
    };
    let manifest = std::fs::read(manifest_path).map_err(|e| e.to_string())?;
    let bundle = std::fs::read(bundle_path).map_err(|e| e.to_string())?;
    // The three paths and sizes belong to CYXDSDK1. This checker consumes
    // unsigned inputs and cannot substitute for kernel signature verification.
    let paths: [&[u8]; 3] = [
        dynamic_image::EXECUTABLE_PATH,
        b"/lib/ld-linux-aarch64.so.1",
        b"/lib/aarch64-linux-gnu/libc.so.6",
    ];
    if manifest.len() != 608
        || &manifest[..8] != b"CYXDSDK1"
        || manifest[8..12] != 1u32.to_le_bytes()
        || manifest[12..16] != 608u32.to_le_bytes()
        || word(&manifest, 16) == 0
        || manifest[64..68] != (paths.len() as u32).to_le_bytes()
        || manifest[68..72] != 4096u32.to_le_bytes()
        || manifest[120..128] != [0; 8]
        || bundle.len() as u64 != word(&manifest, 24)
        || Sha256::digest(&bundle)[..] != manifest[32..64]
    {
        return Err("manifest/container content mismatch".into());
    }
    let generation = word(&manifest, 16);
    let mut plans = Vec::new();
    let mut total_pages = 0;
    let mut total_reads = 0;
    let mut previous_end = 0;
    for (index, expected_path) in paths.iter().enumerate() {
        let record = &manifest[128 + index * 160..128 + (index + 1) * 160];
        if usize::from(record[0]) != index + 1 {
            return Err("unexpected object role".into());
        }
        let path_len = usize::from(record[1]);
        if record[2..8] != [0; 6]
            || record[80..144].get(..path_len) != Some(*expected_path)
            || record[80 + path_len..].iter().any(|&b| b != 0)
        {
            return Err("unexpected object path or reserved fields".into());
        }
        let offset = usize::try_from(word(record, 8)).map_err(|_| "object outside container")?;
        let bytes = usize::try_from(word(record, 16)).map_err(|_| "object outside container")?;
        let end = offset
            .checked_add(bytes)
            .ok_or("object outside container")?;
        let data = bundle
            .get(offset..end)
            .filter(|data| {
                !data.is_empty() && offset >= previous_end && offset.is_multiple_of(4096)
            })
            .ok_or("object outside container")?;
        previous_end = end;
        let digest: [u8; 32] = Sha256::digest(data).into();
        if digest != record[48..80] {
            return Err("object digest differs".into());
        }
        let identity = Identity {
            digest,
            generation,
            bytes: bytes as u64,
        };
        let profile = Region {
            address: word(record, 32),
            size: word(record, 40),
        };
        let bias = word(record, 24);
        let mut metadata = match index {
            0 => paged::MetadataRead::<_, 8192, 64>::executable(
                identity,
                ImageAbi::Aarch64,
                profile,
                bias,
            ),
            1 => paged::MetadataRead::<_, 8192, 64>::interpreter(
                identity,
                ImageAbi::Aarch64,
                profile,
                bias,
            ),
            _ => paged::MetadataRead::<_, 8192, 64>::library(
                identity,
                ImageAbi::Aarch64,
                profile,
                bias,
            ),
        };
        let mut source = Source {
            data,
            identity,
            pending: None,
            reads: 0,
        };
        let plan = loop {
            let before = source.reads;
            let polled = metadata
                .poll(&mut source)
                .map_err(|e| format!("metadata object {index}: {e:?}"))?;
            assert!(source.reads - before <= 1);
            if let Some(plan) = polled {
                break plan;
            }
        };
        if index == 0 && plan.interpreter_path() != Some(paths[1]) {
            return Err("PT_INTERP differs from SDK loader".into());
        }
        let metadata_reads = source.reads;
        let mut pages = 0;
        let mut page_hash = Sha256::new();
        for page in plan.pages() {
            let mut read = dynamic_image::OwnedPageRead::new(&plan, page.address)
                .map_err(|e| format!("page plan: {e:?}"))?;
            while read
                .poll_step(&mut source)
                .map_err(|e| format!("page read: {e:?}"))?
                .is_none()
            {}
            page_hash.update(page.address.to_le_bytes());
            page_hash.update(read.prepared_bytes().unwrap());
            pages += 1;
        }
        println!(
            "object={} bytes={bytes} metadata_reads={metadata_reads} metadata_bytes={} load_pages={pages} page_reads={} staged_sha256={:x}",
            index + 1,
            plan.metadata_bytes(),
            source.reads - metadata_reads,
            page_hash.finalize()
        );
        total_pages += pages;
        total_reads += source.reads;
        plans.push(plan);
    }
    let base = 384u64 << 30;
    let mut stack = [0; 16 * 1024];
    // No vDSO is mapped in this host check. Zero omits AT_SYSINFO_EHDR.
    // Production supplies boot entropy and the actual sealed mapping.
    let entry =
        dynamic_image::build_initial_stack(&mut stack, base, &plans[0], &plans[1], [0x5a; 16], 0)
            .map_err(|e| format!("initial stack: {e:?}"))?;
    assert_eq!(entry.pc, plans[1].entry());
    assert_eq!(entry.tpidr_el0, 0);
    assert_eq!(entry.sp % 16, 0);
    let start = (entry.sp - base) as usize;
    assert_eq!(word(&stack, start), 1);
    assert_eq!(word(&stack, start + 16), 0);
    assert_eq!(word(&stack, start + 32), 0);
    let mut auxv = std::collections::BTreeMap::new();
    let mut cursor = start + 40;
    loop {
        let key = word(&stack, cursor);
        let value = word(&stack, cursor + 8);
        if key == 0 {
            break;
        }
        assert!(auxv.insert(key, value).is_none());
        cursor += 16;
    }
    assert_eq!(auxv.get(&3), Some(&plans[0].phdr_address()));
    assert_eq!(auxv.get(&5), Some(&u64::from(plans[0].phnum())));
    assert_eq!(auxv.get(&6), Some(&4096));
    assert_eq!(auxv.get(&7), Some(&plans[1].load_bias()));
    assert_eq!(auxv.get(&9), Some(&plans[0].entry()));
    assert_eq!(auxv.get(&16), Some(&0));
    assert_eq!(auxv.get(&26).copied().unwrap_or(0), 0);
    assert!(!auxv.contains_key(&33));
    assert!(auxv.contains_key(&25) && auxv.contains_key(&31));
    println!(
        "entry_pc={:#x} stack_sp={:#x} load_pages={total_pages} source_reads={total_reads}\nproof_class=HOST_STRUCTURE\nnative_file_read=NOT_RUN\nguest_execution=NOT_RUN",
        entry.pc, entry.sp
    );
    Ok(())
}

fn main() {
    #[cfg(feature = "linux-elf")]
    if let Err(error) = run() {
        eprintln!("{error}");
        std::process::exit(1);
    }
    #[cfg(not(feature = "linux-elf"))]
    {
        eprintln!("check_async_runtime requires --features linux-elf");
        std::process::exit(1);
    }
}
