//! File formats that can look encrypted because they are compressed.

/// The name of each format and the first bytes of its files. A format can have
/// more than one row.
const FORMATS: [(&str, &[u8]); 18] = [
    ("PNG", b"\x89PNG"),
    ("JPEG", b"\xff\xd8\xff"),
    ("GIF", b"GIF8"),
    ("RIFF, such as WebP and WAV", b"RIFF"),
    ("Godot 4 2D texture", b"GST2"),
    ("MP3 with an ID3 tag", b"ID3"),
    ("MP3", b"\xff\xfb"),
    ("MP3", b"\xff\xf3"),
    ("FLAC", b"fLaC"),
    ("Matroska and WebM", b"\x1a\x45\xdf\xa3"),
    ("WOFF and WOFF2 font", b"wOF"),
    ("PDF", b"%PDF"),
    ("gzip", b"\x1f\x8b"),
    ("bzip2", b"BZh"),
    ("xz", b"\xfd7zXZ"),
    ("Zstandard", b"\x28\xb5\x2f\xfd"),
    ("7z", b"7z\xbc\xaf"),
    ("Android baseline profile", b"pro\0"),
];

/// Whether `data` starts like a file of a format in [`FORMATS`], or is media that
/// [`is_mp4`] or [`is_ogg`] accepts.
pub fn is_known(data: &[u8]) -> bool {
    let mut formats = FORMATS.iter();
    formats.any(|(_, magic)| data.starts_with(magic)) || is_mp4(data) || is_ogg(data)
}

/// Whether `data` starts with two boxes of the ISO base media file format, which
/// MP4 and AVIF use. The first must have the type `ftyp`.
///
/// Malware puts a real `ftyp` box in front of encrypted data, so the first box
/// proves nothing. The rest of the boxes are not checked, because real files can
/// be damaged further on.
fn is_mp4(data: &[u8]) -> bool {
    // A box starts with its size in 4 bytes and its type in 4 characters.
    let Some((size, b"ftyp")) = box_header(data) else {
        return false;
    };
    let Some(rest) = data.get(size..) else {
        return false;
    };
    match box_header(rest) {
        // A size of 0 means that the box ends with the file, and 1 that a larger
        // size field follows the type.
        Some((size, kind)) => {
            (size <= 1 || (8..=rest.len()).contains(&size))
                && kind.iter().all(|c| matches!(c, b' '..=b'~'))
        }
        None => rest.is_empty(),
    }
}

fn box_header(data: &[u8]) -> Option<(usize, &[u8; 4])> {
    let (size, rest) = data.split_first_chunk()?;
    let size = usize::try_from(u32::from_be_bytes(*size)).ok()?;
    Some((size, rest.first_chunk()?))
}

/// Whether `data` starts with an Ogg page that is followed by another page or by
/// the end of the file. Malware also puts a page header in front of encrypted
/// data.
fn is_ogg(data: &[u8]) -> bool {
    const MAGIC: &[u8] = b"OggS";
    // Byte 26 has the number of segments. Their sizes follow, one byte each, and
    // then the segments.
    let end = || {
        let count = usize::from(*data.get(26)?);
        let sizes = data.get(27..27 + count)?;
        Some(27 + count + sizes.iter().copied().map(usize::from).sum::<usize>())
    };
    let next = end().and_then(|end| data.get(end..));
    data.starts_with(MAGIC) && next.is_some_and(|next| next.is_empty() || next.starts_with(MAGIC))
}
