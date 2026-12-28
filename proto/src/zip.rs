//! Which kind of office document a ZIP file is, told by the names of the
//! files it really contains (host and guest must agree on this).
//!
//! Not by searching its bytes: a ZIP that holds a document, or compressed
//! data that happens to spell "xl/", is still an archive; and a document
//! may list other parts long before "word/", or write "word\document.xml".

/// "docx", "xlsx", "pptx", "ods" or "odt"; None for any other ZIP (or no ZIP).
pub fn office_kind(doc: &[u8]) -> Option<&'static str> {
    if !doc.starts_with(b"PK\x03\x04") {
        return None;
    }
    // OpenDocument: the type is the first file, stored as plain text.
    let head = &doc[..doc.len().min(256)];
    let odf = b"mimetypeapplication/vnd.oasis.opendocument";
    if let Some(i) = head.windows(odf.len()).position(|w| w == odf) {
        return Some(if head[i + odf.len()..].starts_with(b".spreadsheet") { "ods" } else { "odt" });
    }
    let mut seen = [false; 3];
    let mut look = |name: &[u8]| {
        let name = name.strip_prefix(b"/").or(name.strip_prefix(b"\\")).unwrap_or(name);
        for (i, dir) in [&b"word"[..], b"xl", b"ppt"].iter().enumerate() {
            let is = |n: &[u8]| n.len() > dir.len() && n[..dir.len()].eq_ignore_ascii_case(dir) && matches!(n[dir.len()], b'/' | b'\\');
            seen[i] |= is(name);
        }
    };
    if directory(doc, &mut look).is_none() {
        // No readable table of contents (damaged on purpose or not; Office
        // offers to repair such files): every file header in there.
        let mut at = 0;
        while let Some(i) = doc[at..].windows(4).position(|w| w == b"PK\x03\x04") {
            at += i;
            let len = le(doc, at + 26, 2).unwrap_or(0) as usize;
            look(doc.get(at + 30..at + 30 + len).unwrap_or_default());
            at += 4;
        }
    }
    ["docx", "xlsx", "pptx"].into_iter().zip(seen).find(|(_, s)| *s).map(|(k, _)| k)
}

fn le(doc: &[u8], at: usize, n: usize) -> Option<u64> {
    let b = doc.get(at..at.checked_add(n)?)?;
    Some(b.iter().rev().fold(0, |v, &b| v << 8 | b as u64))
}

/// Calls `look` with every name in the ZIP's table of contents. None if
/// there is no complete one.
fn directory(doc: &[u8], look: &mut impl FnMut(&[u8])) -> Option<()> {
    // The end record: 22 bytes and a comment of up to 64 KB.
    let from = doc.len().saturating_sub(22 + 65535);
    let end = from + doc[from..].windows(4).rposition(|w| w == b"PK\x05\x06")?;
    let (mut count, mut size, mut start) = (le(doc, end + 10, 2)?, le(doc, end + 12, 4)?, le(doc, end + 16, 4)?);
    if count == 0xFFFF || size == 0xFFFF_FFFF || start == 0xFFFF_FFFF {
        // ZIP64: the real numbers are in a record of their own.
        let loc = end.checked_sub(20)?;
        if doc.get(loc..loc + 4)? != b"PK\x06\x07" {
            return None;
        }
        let z = usize::try_from(le(doc, loc + 8, 8)?).ok()?;
        if doc.get(z..z.checked_add(4)?)? != b"PK\x06\x06" {
            return None;
        }
        (count, size, start) = (le(doc, z + 32, 8)?, le(doc, z + 40, 8)?, le(doc, z + 48, 8)?);
    }
    let mut at = usize::try_from(start).ok()?;
    let stop = at.checked_add(usize::try_from(size).ok()?)?;
    if count == 0 || stop > end {
        return None;
    }
    for _ in 0..count {
        if doc.get(at..at.checked_add(4)?)? != b"PK\x01\x02" {
            return None;
        }
        let name = le(doc, at + 28, 2)? as usize;
        look(doc.get(at + 46..at + 46 + name)?);
        at += 46 + name + le(doc, at + 30, 2)? as usize + le(doc, at + 32, 2)? as usize;
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A ZIP with these stored files (checksums left out: nobody checks here).
    fn zip(files: &[(&str, &[u8])]) -> Vec<u8> {
        let (mut out, mut dir) = (Vec::new(), Vec::new());
        for (name, data) in files {
            let at = out.len() as u32;
            let sizes = [(data.len() as u32).to_le_bytes(), (data.len() as u32).to_le_bytes()].concat();
            let n = (name.len() as u16).to_le_bytes();
            out.extend([&b"PK\x03\x04"[..], &[0; 14], &sizes, &n, &[0; 2], name.as_bytes(), data].concat());
            dir.extend([&b"PK\x01\x02"[..], &[0; 16], &sizes, &n, &[0; 12], &at.to_le_bytes(), name.as_bytes()].concat());
        }
        let n = (files.len() as u16).to_le_bytes();
        let (size, at) = ((dir.len() as u32).to_le_bytes(), (out.len() as u32).to_le_bytes());
        out.extend(dir);
        out.extend([&b"PK\x05\x06"[..], &[0; 4], &n, &n, &size, &at, &[0; 2]].concat());
        out
    }

    #[test]
    fn documents() {
        let big = vec![b'x'; 9000];
        for (part, kind) in [("word/document.xml", "docx"), ("word\\document.xml", "docx"), ("/Word/document.xml", "docx"), ("xl/workbook.xml", "xlsx"), ("ppt/presentation.xml", "pptx")] {
            // The telling part far behind the start of the file.
            let doc = zip(&[("[Content_Types].xml", b"x"), ("customXml/item1.xml", &big), (part, b"x")]);
            assert_eq!(office_kind(&doc), Some(kind), "{part}");
            // Without its table of contents.
            assert_eq!(office_kind(&doc[..doc.len() - 30]), Some(kind), "{part}, damaged");
        }
        assert_eq!(office_kind(&zip(&[("mimetype", b"application/vnd.oasis.opendocument.text")])), Some("odt"));
        assert_eq!(office_kind(&zip(&[("mimetype", b"application/vnd.oasis.opendocument.spreadsheet")])), Some("ods"));
    }

    #[test]
    fn archives() {
        let inner = zip(&[("word/document.xml", b"x")]);
        for files in [&[("report.docx", &inner[..])][..], &[("a.bin", b"word/ xl/ ppt/")], &[("my/word/a.txt", b"x")], &[("words/a.txt", b"x")]] {
            assert_eq!(office_kind(&zip(files)), None, "{}", files[0].0);
        }
        assert_eq!(office_kind(b""), None);
        assert_eq!(office_kind(b"PK\x03\x04"), None);
        assert_eq!(office_kind(b"%PDF-1.7 word/"), None);
    }

    #[test]
    fn hostile_input_does_not_panic() {
        let doc = zip(&[("[Content_Types].xml", b"x"), ("word/document.xml", b"x")]);
        for i in 0..doc.len() {
            office_kind(&doc[..i]);
            for v in [0, 0x7F, 0xFF] {
                let mut d = doc.clone();
                d[i] = v;
                office_kind(&d);
                if i + 8 <= d.len() {
                    d[i..i + 8].fill(v);
                    office_kind(&d);
                }
            }
        }
    }
}
