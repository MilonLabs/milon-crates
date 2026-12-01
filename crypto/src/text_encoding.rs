//! Text decoding for public keys and signatures with fixed byte lengths.

pub(crate) fn decode<'a>(
    text: &str,
    output: &'a mut [u8],
    accepts_hex_len: impl FnOnce(usize) -> bool,
) -> Option<&'a [u8]> {
    let text = text.trim();
    let hex = text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))
        .unwrap_or(text);
    let hex_len = hex.len() / 2;
    if hex.len().is_multiple_of(2)
        && hex_len <= output.len()
        && accepts_hex_len(hex_len)
        && faster_hex::hex_decode(hex.as_bytes(), &mut output[..hex_len]).is_ok()
    {
        return Some(&output[..hex_len]);
    }

    // log(256) / log(58) < 1.38. Leading zero bytes take one character each.
    if text.len() > (output.len() * 138).div_ceil(100) {
        return None;
    }
    let len = bs58::decode(text).onto(&mut *output).ok()?;
    Some(&output[..len])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selects_hex_by_length_and_bounds_base58() {
        let mut output = [0; 32];
        assert_eq!(
            decode(" 0X00ff ", &mut output, |n| n == 2),
            Some(&[0, 255][..])
        );
        assert_eq!(
            decode(&"1".repeat(32), &mut output, |n| n == 32),
            Some(&[0; 32][..])
        );
        assert!(decode(&"1".repeat(4096), &mut output, |n| n == 32).is_none());
        let max_value = [255; 32];
        let encoded = bs58::encode(max_value).into_string();
        assert_eq!(
            decode(&encoded, &mut output, |n| n == 32),
            Some(&max_value[..])
        );
    }
}
