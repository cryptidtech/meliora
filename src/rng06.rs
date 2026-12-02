// SPDX-License-Identifier: MIT OR Apache-2.0
//! Bridge a Meliora rng (rand_core 0.10) onto rand_core 0.6 traits for
//! backends still on that generation (ZF frost, fn-dsa).

use rand_core::CryptoRng;

pub(crate) struct RngBridge<'a>(pub(crate) &'a mut dyn CryptoRng);

impl rand_core_06::RngCore for RngBridge<'_> {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        self.0.fill_bytes(&mut b);
        u32::from_le_bytes(b)
    }
    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.0.fill_bytes(&mut b);
        u64::from_le_bytes(b)
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.0.fill_bytes(dest);
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core_06::Error> {
        self.0.fill_bytes(dest);
        Ok(())
    }
}
impl rand_core_06::CryptoRng for RngBridge<'_> {}
