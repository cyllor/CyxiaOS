//! Linux AArch64 userspace reads the virtual count in the Abseil mutex path.
//! Leave CNTKCTL and the permissions of all other EL0 clients untouched.
pub(super) fn resume_read(
    esr: u64,
    pc: &mut u64,
    regs: &mut [u64; 31],
    read: impl FnOnce() -> u64,
) -> bool {
    // EC=0x18, IL=1, MRS S3_3_C14_C0_2. Only Rt (ISS[9:5]) varies.
    if esr & !(31 << 5) != 0x6234_f801 || !pc.is_multiple_of(4) {
        return false;
    }
    let Some(next) = pc.checked_add(4) else {
        return false;
    };
    let value = read();
    if let Some(dest) = regs.get_mut(((esr >> 5) & 31) as usize) {
        *dest = value;
    } // Rt=31 is XZR.
    *pc = next;
    true
}
