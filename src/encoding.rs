//! LEB128 and MUTF-8 decoders. All return (value, bytes consumed).
//! ref: https://source.android.com/devices/tech/dalvik/dex-format#leb128

pub fn parse_uleb128(data: &[u8]) -> (u64, usize) {
    let mut result: u64 = 0;
    let mut shift = 0u32;
    let mut i = 0usize;
    loop {
        let byte = data[i];
        result |= ((byte & 0x7f) as u64) << shift;
        shift += 7;
        i += 1;
        if byte & 0x80 == 0 {
            break;
        }
    }
    (result, i)
}

pub fn parse_sleb128(data: &[u8]) -> (i64, usize) {
    let mut result: i64 = 0;
    let mut shift = 0u32;
    let mut i = 0usize;
    loop {
        let byte = data[i];
        result |= ((byte & 0x7f) as i64) << shift;
        shift += 7;
        i += 1;
        if byte & 0x80 == 0 {
            if shift < 64 && byte & 0x40 != 0 {
                result |= -1i64 << shift;
            }
            break;
        }
    }
    (result, i)
}

//NOTE lone surrogates (invalid in a Rust String) become U+FFFD; valid pairs combine
pub fn parse_mutf8(data: &[u8]) -> (String, usize) {
    let mut out = String::new();
    let mut pending_high: Option<u32> = None;
    let mut i = 0usize;

    let push_cp = |out: &mut String, pending_high: &mut Option<u32>, cp: u32| {
        if let Some(hi) = *pending_high {
            *pending_high = None;
            if (0xDC00..=0xDFFF).contains(&cp) {
                let combined = 0x10000 + ((hi - 0xD800) << 10) + (cp - 0xDC00);
                out.push(char::from_u32(combined).unwrap_or('\u{FFFD}'));
                return;
            }
            out.push('\u{FFFD}');
        }
        if (0xD800..=0xDBFF).contains(&cp) {
            *pending_high = Some(cp);
        } else if (0xDC00..=0xDFFF).contains(&cp) {
            out.push('\u{FFFD}');
        } else {
            out.push(char::from_u32(cp).unwrap_or('\u{FFFD}'));
        }
    };

    while data[i] != 0 {
        let b = data[i];
        if b & 0x80 == 0 {
            push_cp(&mut out, &mut pending_high, b as u32);
            i += 1;
        } else if b & 0x20 == 0 {
            if data[i] == 0xc0 && data[i + 1] == 0x80 {
                push_cp(&mut out, &mut pending_high, 0);
            } else {
                let cp = (((b & 0x1f) as u32) << 6) | ((data[i + 1] & 0x3f) as u32);
                push_cp(&mut out, &mut pending_high, cp);
            }
            i += 2;
        } else {
            let cp = (((b & 0x0f) as u32) << 12)
                | (((data[i + 1] & 0x3f) as u32) << 6)
                | ((data[i + 2] & 0x3f) as u32);
            push_cp(&mut out, &mut pending_high, cp);
            i += 3;
        }
    }

    if pending_high.is_some() {
        out.push('\u{FFFD}');
    }

    (out, i + 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn leb128_examples() {
        assert_eq!(parse_sleb128(b"\x00"), (0, 1));
        assert_eq!(parse_uleb128(b"\x00"), (0, 1));
        assert_eq!(parse_sleb128(b"\x7f"), (-1, 1));
        assert_eq!(parse_uleb128(b"\x7f"), (127, 1));
        assert_eq!(parse_sleb128(b"\x80\x7f"), (-128, 2));
        assert_eq!(parse_uleb128(b"\x80\x7f"), (16256, 2));
        assert_eq!(parse_uleb128(b"\xff\xff\xff\xff\x0f"), (0xFFFFFFFF, 5));
        assert_eq!(parse_sleb128(b"\x9b\xf1\x59"), (-624485, 3));
        assert_eq!(parse_uleb128(b"\xe5\x8e\x26"), (624485, 3));
    }

    #[test]
    fn mutf8_examples() {
        assert_eq!(parse_mutf8(b"\x00"), ("".to_string(), 1));
        assert_eq!(parse_mutf8(b"\xc0\x80\x00"), ("\u{0}".to_string(), 3));
        assert_eq!(parse_mutf8(b"hello\x00"), ("hello".to_string(), 6));
        assert_eq!(parse_mutf8(b"\xc2\xa2\x00"), ("\u{a2}".to_string(), 3));
        assert_eq!(
            parse_mutf8(b"\xe2\x82\xac\x00"),
            ("\u{20ac}".to_string(), 4)
        );
        assert_eq!(
            parse_mutf8(b"\xed\xae\x80\xed\xb0\x80\x00"),
            ("\u{f0000}".to_string(), 7)
        );
    }
}
