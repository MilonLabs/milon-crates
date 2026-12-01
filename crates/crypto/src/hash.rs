//! Domain-separated BLAKE3 hashing for the Milon protocol.
//!
//! Each protocol hash covers `MILON_ROOT_DOMAIN || domain || parts` in order.
//! The hasher supplies the root prefix. Callers supply the domain for their use case.

pub(crate) const MILON_ROOT_DOMAIN: &[u8] = b"Milon-blake3";

/// Returns a BLAKE3 hasher initialized with the Milon root prefix and `domain` for incremental updates.
#[inline]
pub fn hash32_hasher(domain: &'static [u8]) -> blake3::Hasher {
    let mut hasher = blake3::Hasher::new();
    hasher.update(MILON_ROOT_DOMAIN);
    hasher.update(domain);
    hasher
}

/// Hashes the Milon root prefix, `domain`, and the concatenated parts into 32 bytes.
#[inline]
pub fn hash32(
    domain: &'static [u8],
    parts: impl IntoIterator<Item = impl AsRef<[u8]>>,
) -> [u8; 32] {
    let mut hasher = hash32_hasher(domain);
    for part in parts {
        hasher.update(part.as_ref());
    }
    *hasher.finalize().as_bytes()
}

/// Same domain hash as [`hash32`] for one payload. Short preimages use
/// BLAKE3's one-shot path, avoiding the incremental hasher's tree bookkeeping.
/// Larger payloads retain the incremental path without allocating a combined input.
#[inline]
pub fn hash32_one_part(domain: &'static [u8], payload: &[u8]) -> [u8; 32] {
    let prefix_len = MILON_ROOT_DOMAIN.len().saturating_add(domain.len());
    let total = prefix_len.saturating_add(payload.len());
    if total <= blake3::CHUNK_LEN {
        let mut input = [0u8; blake3::CHUNK_LEN];
        input[..MILON_ROOT_DOMAIN.len()].copy_from_slice(MILON_ROOT_DOMAIN);
        input[MILON_ROOT_DOMAIN.len()..prefix_len].copy_from_slice(domain);
        input[prefix_len..total].copy_from_slice(payload);
        return *blake3::hash(&input[..total]).as_bytes();
    }
    hash32(domain, [payload])
}

/// Hash four independent short domain-separated inputs using BLAKE3's SIMD
/// block backend. Each message keeps chunk counter zero and its own root flag.
/// Mixed block counts, long inputs and portable backends use the ordinary path.
pub fn hash32_four(domain: &'static [u8], payloads: [&[u8]; 4]) -> [[u8; 32]; 4] {
    let fallback = || payloads.map(|p| hash32(domain, [p]));
    let prefix = MILON_ROOT_DOMAIN.len().saturating_add(domain.len());
    let total = prefix.saturating_add(payloads[0].len());
    if total <= 64 || total > blake3::CHUNK_LEN {
        return fallback();
    }
    // Leave the last block (even if full) for CHUNK_END | ROOT compression.
    let blocks = (total - 1) / 64;
    if payloads.iter().any(|p| {
        let n = prefix.saturating_add(p.len());
        n <= 64 || n > blake3::CHUNK_LEN || (n - 1) / 64 != blocks
    }) {
        return fallback();
    }
    let platform = blake3::platform::Platform::detect();
    if platform.simd_degree() < 4 {
        return fallback();
    }
    let mut inputs = [[0u8; blake3::CHUNK_LEN]; 4];
    for (input, payload) in inputs.iter_mut().zip(payloads) {
        input[..MILON_ROOT_DOMAIN.len()].copy_from_slice(MILON_ROOT_DOMAIN);
        input[MILON_ROOT_DOMAIN.len()..prefix].copy_from_slice(domain);
        input[prefix..prefix + payload.len()].copy_from_slice(payload);
    }
    macro_rules! dispatch {
        ($($n:literal),*) => { match blocks * 64 {
            $($n => hash_four_blocks::<$n>(&inputs, payloads.map(|p| prefix + p.len()), platform),)*
            _ => unreachable!(),
        }};
    }
    dispatch!(
        64, 128, 192, 256, 320, 384, 448, 512, 576, 640, 704, 768, 832, 896, 960
    )
}

fn hash_four_blocks<const N: usize>(
    inputs: &[[u8; blake3::CHUNK_LEN]; 4],
    lengths: [usize; 4],
    platform: blake3::platform::Platform,
) -> [[u8; 32]; 4] {
    // BLAKE3 regular-hash IV and flags. hash_many processes only non-final
    // blocks; no parent nodes or tree merges are used for these single chunks.
    const IV: [u32; 8] = [
        0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB,
        0x5BE0CD19,
    ];
    const CHUNK_START: u8 = 1;
    const CHUNK_END: u8 = 2;
    const ROOT: u8 = 8;
    let refs: [&[u8; N]; 4] = std::array::from_fn(|i| inputs[i][..N].try_into().unwrap());
    let mut cvs = [0u8; 128];
    platform.hash_many(
        &refs,
        &IV,
        0,
        blake3::IncrementCounter::No,
        0,
        CHUNK_START,
        0,
        &mut cvs,
    );
    std::array::from_fn(|i| {
        let mut cv = std::array::from_fn(|j| {
            u32::from_le_bytes(cvs[i * 32 + j * 4..i * 32 + j * 4 + 4].try_into().unwrap())
        });
        platform.compress_in_place(
            &mut cv,
            inputs[i][N..N + 64].try_into().unwrap(),
            (lengths[i] - N) as u8,
            0,
            CHUNK_END | ROOT,
        );
        let mut out = [0u8; 32];
        let (chunks, _) = out.as_chunks_mut::<4>();
        for (word, dest) in cv.iter().zip(chunks) {
            *dest = word.to_le_bytes();
        }
        out
    })
}

/// Returns the first `n` indices in ascending order of `hash32(domain, seed || item)`, breaking ties by item bytes.
pub fn rank_take_n(
    domain: &'static [u8],
    seed: &[u8; 32],
    item_keys: &[&[u8]],
    n: usize,
) -> Vec<usize> {
    let mut scored: Vec<([u8; 32], &[u8], usize)> = item_keys
        .iter()
        .enumerate()
        .map(|(index, key)| (hash32(domain, [seed.as_slice(), *key]), *key, index))
        .collect();
    scored.sort_by(|left, right| left.0.cmp(&right.0).then_with(|| left.1.cmp(right.1)));
    scored
        .into_iter()
        .take(n)
        .map(|(_, _, index)| index)
        .collect()
}

/// Uses the same input as [`hash32`] and returns 64 bytes of BLAKE3 extendable output.
#[inline]
pub fn hash64(
    domain: &'static [u8],
    parts: impl IntoIterator<Item = impl AsRef<[u8]>>,
) -> [u8; 64] {
    let mut hasher = hash32_hasher(domain);
    for part in parts {
        hasher.update(part.as_ref());
    }
    let mut out = [0u8; 64];
    hasher.finalize_xof().fill(&mut out);
    out
}

#[cfg(test)]
mod one_part_tests {
    use super::*;
    #[test]
    fn one_part_preserves_domain_hash_at_block_and_chunk_boundaries() {
        for domain in [
            b"".as_slice(),
            b"milon.tx-history.leaf.v1".as_slice(),
            &[17u8; 1100],
        ] {
            let prefix = MILON_ROOT_DOMAIN.len() + domain.len();
            let mut lengths = vec![
                0, 1, 63, 64, 65, 167, 533, 561, 565, 1023, 1024, 1025, 2048, 8192, 48000,
            ];
            for boundary in [64usize, 128, 1024, 2048] {
                let n = boundary.saturating_sub(prefix);
                lengths.extend([n.saturating_sub(1), n, n + 1]);
            }
            for len in lengths {
                let bytes: Vec<_> = (0..len)
                    .map(|i| (i.wrapping_mul(173) % 251) as u8)
                    .collect();
                assert_eq!(
                    hash32_one_part(domain, &bytes),
                    hash32(domain, [&bytes]),
                    "domain_len={} len={len}",
                    domain.len()
                );
            }
        }
    }
}

#[cfg(test)]
mod four_tests {
    use super::*;
    #[test]
    fn four_hashes_match_incremental_for_lengths_contents_and_fallbacks() {
        for domain in [
            b"".as_slice(),
            b"milon.tx-history.leaf.v1".as_slice(),
            &[17u8; 1100],
        ] {
            for len in 0..=1100usize {
                let data: [Vec<u8>; 4] = std::array::from_fn(|i| {
                    (0..len + i % 3)
                        .map(|j| ((j * 173 + i * 71) % 251) as u8)
                        .collect()
                });
                let refs = data.each_ref().map(|v| v.as_slice());
                assert_eq!(
                    hash32_four(domain, refs),
                    refs.map(|v| hash32(domain, [v])),
                    "domain_len={} len={len}",
                    domain.len()
                );
            }
            for lengths in [
                [0, 1, 565, 48000],
                [565, 561, 562, 564],
                [1024, 8192, 0, 128],
            ] {
                let data = lengths.map(|n| vec![173; n]);
                let refs = data.each_ref().map(|v| v.as_slice());
                assert_eq!(hash32_four(domain, refs), refs.map(|v| hash32(domain, [v])));
            }
        }
    }
}
