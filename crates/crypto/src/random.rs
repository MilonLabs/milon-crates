//! Cryptographically secure randomness from the operating system.

use rand::{TryRng, rngs::SysRng};

/// Reads exactly 32 bytes from the operating system's cryptographically secure random number generator.
///
/// Panics if the operating system cannot supply secure randomness. The node requires this source.
pub fn secure_random_32() -> [u8; 32] {
    let mut output = [0u8; 32];
    SysRng
        .try_fill_bytes(&mut output)
        .expect("operating-system CSPRNG unavailable");
    output
}

#[cfg(test)]
mod tests {
    use super::secure_random_32;

    #[test]
    fn secure_random_32_reads_from_the_os() {
        let _ = secure_random_32();
    }
}
