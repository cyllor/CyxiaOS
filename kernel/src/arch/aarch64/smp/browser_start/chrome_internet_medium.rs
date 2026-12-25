//! TEST-ONLY full Chrome with NSS and SC font subsets. Bind this image only.
//! Select with v0303-desktop-chrome-selftest + v0303-cosmic-net-internet.
//! External browser.v5 SHA-256 (not interchangeable with the offline medium):
//! 235f3911acf19668b27005877cc361853eeec35441c8cc8da5e3d859ff0f4e29
//! Chrome SHA-256 is unchanged from the offline desktop package. The additional
//! runtime includes NSS softoken, freebl, nssdbm, trust roots and SQLite.
pub(crate) const FILES: usize = 4931;
pub(crate) const ELFS: usize = 95;
pub(crate) const PAGES: usize = 248572;
pub(super) const PAYLOAD: usize = 9224192;
#[rustfmt::skip]
pub(super) const ROOT: [u8; 32] = [47, 211, 53, 61, 37, 242, 119, 104, 155, 75, 175, 232, 244, 10, 203, 134, 113, 23, 8, 15, 217, 196, 198, 221, 107, 68, 197, 240, 223, 225, 203, 169];
