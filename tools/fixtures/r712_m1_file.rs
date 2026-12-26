//! Bounded FILE v4 read and retirement through the stock signed CPU3 owner.
use super::{batch, now, retry};

fn request(endpoint: u64, selector: u64, input: &[u8], output: &mut [u8]) -> Result<(), i64> {
    retry(
        0x50,
        [
            endpoint,
            input.as_ptr() as u64,
            input.len() as u64,
            selector,
            output.as_mut_ptr() as u64,
            output.len() as u64,
        ],
    )
}

fn header(frame: &mut [u8], operation: u16, id: u64) {
    let n = (frame.len() - 32) as u32;
    frame[..8].copy_from_slice(&0x0020_0004_4359_4651u64.to_le_bytes());
    frame[8..10].copy_from_slice(&operation.to_le_bytes());
    frame[12..16].copy_from_slice(&n.to_le_bytes());
    frame[16..24].copy_from_slice(&id.to_le_bytes());
}

pub(super) fn infer([epoch, endpoint, cap]: [u64; 3], p: &mut [u64; 16]) -> Result<(), i64> {
    if epoch == 0 || endpoint & 0xffff != 0xf210 || cap == 0 {
        return Err(-110);
    }
    let mut model = [0u8; 52];
    model[..8].copy_from_slice(b"CYXMDL01");
    // Six eight-byte FILE reads cover all 44 trained coefficient bytes and
    // four trailing zero bytes. Nothing from the embedded weights is used.
    for id in 1..=6 {
        if id > 1 {
            let next = (now()? / 100_000_000 + 1) * 100_000_000;
            retry(3, [next + 5_000_000, 0, 0, 0, 0, 0])?;
        }
        let mut read = [0; 44];
        let mut reply = [0; 384];
        header(&mut read, 3, id);
        let offset = 8 * (id - 1);
        read[32..40].copy_from_slice(&offset.to_le_bytes());
        read[40..44].copy_from_slice(&8u32.to_le_bytes());
        request(endpoint, cap, &read, &mut reply)?;
        if reply[8..16] != id.to_le_bytes()
            || reply[16..24] == [0; 8]
            || reply[36..40] != 8u32.to_le_bytes()
            || reply[72..80] != 1u64.to_le_bytes()
        {
            return Err(-111);
        }
        let start = 8 + offset as usize;
        let count = (52 - start).min(8);
        model[start..start + count].copy_from_slice(&reply[128..128 + count]);
        if reply[128 + count..136].iter().any(|b| *b != 0) {
            return Err(-112);
        }
        let mut ack = [0; 88];
        header(&mut ack, 15, id);
        ack[32..40].copy_from_slice(&epoch.to_le_bytes());
        ack[40..48].copy_from_slice(&reply[16..24]);
        ack[48..56].copy_from_slice(&id.to_le_bytes());
        ack[56..88].copy_from_slice(&reply[80..112]);
        request(endpoint, 0, &ack, &mut [0; 128])?;
        p[12] += count as u64;
    }
    batch(&model, p)
}
