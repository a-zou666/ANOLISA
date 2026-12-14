//! Decode only the ASCII fields after the opaque Linux task name.

use std::str::SplitWhitespace;

pub(crate) fn fields(stat: &[u8]) -> Option<SplitWhitespace<'_>> {
    // comm can contain non-UTF-8 bytes, whitespace and parentheses. Its final
    // closing parenthesis is the boundary before the kernel's numeric fields.
    let end = stat.iter().rposition(|byte| *byte == b')')?;
    std::str::from_utf8(&stat[end + 1..])
        .ok()
        .map(str::split_whitespace)
}

#[cfg(test)]
mod tests {
    use super::fields;

    #[test]
    fn task_name_bytes_do_not_change_identity_fields() {
        let suffix = b" S 42 123 123 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 987654 4096\n";
        for name in [b"normal".as_slice(), b"name\xff) (\n", b"nested) S 99 ("] {
            let mut stat = b"123 (".to_vec();
            stat.extend_from_slice(name);
            stat.push(b')');
            stat.extend_from_slice(suffix);
            let fields: Vec<_> = fields(&stat).unwrap().collect();
            assert_eq!(fields[0], "S");
            assert_eq!(fields[1], "42");
            assert_eq!(fields[19], "987654");
        }
    }

    #[test]
    fn invalid_suffix_is_rejected_without_lossy_decoding() {
        assert!(fields(b"123 (name) S 42 \xff").is_none());
        assert!(fields(b"123 missing-delimiter S 42").is_none());
    }
}
