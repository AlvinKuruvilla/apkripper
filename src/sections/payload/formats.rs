//! File formats that can look encrypted because they are compressed.

/// The name of each format and the first bytes of its files. A format can have
/// more than one row.
const FORMATS: [(&str, &[u8]); 19] = [
    ("PNG", b"\x89PNG"),
    ("JPEG", b"\xff\xd8\xff"),
    ("GIF", b"GIF8"),
    ("RIFF, such as WebP and WAV", b"RIFF"),
    ("Godot 4 2D texture", b"GST2"),
    ("Ogg", b"OggS"),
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

/// Whether `data` starts like a file of a format in [`FORMATS`], or has `ftyp`
/// at offset 4, as files built on the ISO base media file format do, such as MP4
/// and AVIF.
pub fn is_known(data: &[u8]) -> bool {
    let mut formats = FORMATS.iter();
    formats.any(|(_, magic)| data.starts_with(magic)) || data.get(4..8) == Some(b"ftyp")
}
