//! Stores a manifest in TAR-family archives, using only the standard library.
//!
//! Each flavor appends a frame after the archive, which leaves every original
//! byte in place and needs no recompression:
//!
//! - `.tar`: an ordinary entry after the end-of-archive blocks
//! - `.tar.gz`: a gzip member holding one stored block
//! - `.tar.xz`: an xz stream holding one uncompressed LZMA2 chunk
//! - `.tar.zst`: a zstd skippable frame
//!
//! `tar` stops at the end-of-archive blocks, so it does not extract the frame.

use std::fmt;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::ops::Range;

const FRAME_NAME: &str = "significant.c2pa";
const MAX_PAYLOAD: usize = 0xFFFF;
const MAX_TRAILER_PAYLOAD: usize = 1024 * 1024;
const BLOCK: usize = 512;

const GZIP_MAGIC: &[u8] = b"\x1F\x8B";
const XZ_MAGIC: &[u8] = b"\xFD7zXZ\0";
const ZSTD_MAGIC: &[u8] = b"\x28\xB5\x2F\xFD";
const ZSTD_SKIPPABLE: u32 = 0x184D_2A5C;
const ZSTD_TAG: &[u8] = b"SIGNIFIC";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Tar,
    TarGz,
    TarXz,
    TarZst,
}

impl Kind {
    /// Finds the archive type from a file name, ignoring case.
    pub fn from_name(name: &str) -> Option<(Self, &'static str)> {
        const SUFFIXES: &[(&str, Kind)] = &[
            (".tar.gz", Kind::TarGz),
            (".tgz", Kind::TarGz),
            (".tar.xz", Kind::TarXz),
            (".txz", Kind::TarXz),
            (".tar.zst", Kind::TarZst),
            (".tzst", Kind::TarZst),
            (".tar", Kind::Tar),
        ];
        let name = name.to_ascii_lowercase();
        SUFFIXES
            .iter()
            .find(|(suffix, _)| name.ends_with(suffix))
            .map(|(suffix, kind)| (*kind, *suffix))
    }

    pub fn media_type(self) -> &'static str {
        match self {
            Self::Tar => "application/x-tar",
            Self::TarGz => "application/gzip",
            Self::TarXz => "application/x-xz",
            Self::TarZst => "application/zstd",
        }
    }

    fn magic(self) -> &'static [u8] {
        match self {
            Self::Tar => b"",
            Self::TarGz => GZIP_MAGIC,
            Self::TarXz => XZ_MAGIC,
            Self::TarZst => ZSTD_MAGIC,
        }
    }
}

#[derive(Debug)]
pub enum ArchiveError {
    Io(io::Error),
    Malformed(&'static str),
    Unsupported(&'static str),
    AlreadyPresent,
    TooLarge(usize),
    PayloadSize { expected: u64, got: u64 },
}

impl fmt::Display for ArchiveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "I/O error: {error}"),
            Self::Malformed(detail) => write!(f, "malformed archive: {detail}"),
            Self::Unsupported(detail) => write!(f, "unsupported archive layout: {detail}"),
            Self::AlreadyPresent => f.write_str("archive already contains a manifest"),
            Self::TooLarge(len) => write!(f, "manifest of {len} bytes is too large"),
            Self::PayloadSize { expected, got } => {
                write!(f, "replacement payload is {got} bytes, expected {expected}")
            }
        }
    }
}

impl std::error::Error for ArchiveError {}

impl From<io::Error> for ArchiveError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

type Result<T> = std::result::Result<T, ArchiveError>;

/// Location of a manifest and of the bytes that depend on it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Embedded {
    /// The manifest bytes.
    pub payload: Range<u64>,
    /// Ranges to leave out of the content hash, in file order.
    pub exclusions: Vec<Range<u64>>,
    kind: Kind,
}

fn max_payload(kind: Kind) -> usize {
    match kind {
        Kind::Tar | Kind::TarZst => MAX_TRAILER_PAYLOAD,
        Kind::TarGz => MAX_PAYLOAD,
        Kind::TarXz => MAX_PAYLOAD + 1,
    }
}

/// Adds `placeholder` to the archive.
pub fn embed_placeholder<F: Read + Write + Seek>(
    kind: Kind,
    f: &mut F,
    placeholder: &[u8],
) -> Result<Embedded> {
    if placeholder.len() > max_payload(kind) {
        return Err(ArchiveError::TooLarge(placeholder.len()));
    }
    if trailer_find(kind, f)?.is_some() {
        return Err(ArchiveError::AlreadyPresent);
    }
    check_magic(kind, f)?;
    trailer_embed(kind, f, placeholder)
}

/// Overwrites the placeholder with a final manifest of the same size.
pub fn write_payload<F: Write + Seek>(f: &mut F, at: &Embedded, payload: &[u8]) -> Result<()> {
    let expected = at.payload.end - at.payload.start;
    if payload.len() as u64 != expected {
        return Err(ArchiveError::PayloadSize {
            expected,
            got: payload.len() as u64,
        });
    }
    f.seek(SeekFrom::Start(at.exclusions[0].start))?;
    f.write_all(&frame(at.kind, payload))?;
    f.flush()?;
    Ok(())
}

/// Returns the stored manifest and its location, if present.
pub fn read_payload<R: Read + Seek>(kind: Kind, r: &mut R) -> Result<Option<(Vec<u8>, Embedded)>> {
    let Some(at) = trailer_find(kind, r)? else {
        return Ok(None);
    };
    let len = at.payload.end - at.payload.start;
    r.seek(SeekFrom::Start(at.payload.start))?;
    let mut payload = vec![0; len as usize];
    r.read_exact(&mut payload)?;
    Ok(Some((payload, at)))
}

/// Removes the manifest. Returns `false` if there is none.
pub fn remove(kind: Kind, f: &mut File) -> Result<bool> {
    let Some(at) = trailer_find(kind, f)? else {
        return Ok(false);
    };
    f.set_len(at.exclusions[0].start)?;
    f.flush()?;
    Ok(true)
}

fn check_magic<R: Read + Seek>(kind: Kind, r: &mut R) -> Result<()> {
    let magic = kind.magic();
    let mut head = vec![0; magic.len()];
    r.seek(SeekFrom::Start(0))?;
    r.read_exact(&mut head)
        .map_err(|_| ArchiveError::Malformed("file is too short"))?;
    if head != magic {
        return Err(ArchiveError::Malformed(
            "contents do not match the file name",
        ));
    }
    Ok(())
}

// Appended frames

fn trailer_embed<F: Read + Write + Seek>(
    kind: Kind,
    f: &mut F,
    placeholder: &[u8],
) -> Result<Embedded> {
    let start = f.seek(SeekFrom::End(0))?;
    if kind == Kind::Tar {
        if start < 1024 || !start.is_multiple_of(BLOCK as u64) {
            return Err(ArchiveError::Malformed("not a whole number of TAR blocks"));
        }
        let mut end = [0; 1024];
        f.seek(SeekFrom::Start(start - 1024))?;
        f.read_exact(&mut end)?;
        if end.iter().any(|byte| *byte != 0) {
            return Err(ArchiveError::Unsupported(
                "TAR has no end-of-archive blocks",
            ));
        }
    }
    let bytes = frame(kind, placeholder);
    f.seek(SeekFrom::Start(start))?;
    f.write_all(&bytes)?;
    f.flush()?;
    Ok(frame_location(kind, start, placeholder.len()))
}

fn frame_location(kind: Kind, start: u64, payload_len: usize) -> Embedded {
    let payload = start + payload_offset(kind) as u64;
    let whole_frame = start..start + frame_len(kind, payload_len) as u64;
    Embedded {
        payload: payload..payload + payload_len as u64,
        exclusions: vec![whole_frame],
        kind,
    }
}

fn trailer_find<R: Read + Seek>(kind: Kind, r: &mut R) -> Result<Option<Embedded>> {
    let file_len = r.seek(SeekFrom::End(0))?;
    let limit = max_payload(kind);
    let window = (frame_len(kind, limit) as u64).min(file_len);
    let base = file_len - window;
    r.seek(SeekFrom::Start(base))?;
    let mut tail = vec![0; window as usize];
    r.read_exact(&mut tail)?;

    let marker = frame_marker(kind);
    for position in 0..tail.len().saturating_sub(marker.len() - 1) {
        if !tail[position..].starts_with(&marker) {
            continue;
        }
        let candidate = &tail[position..];
        let frame_start = base + position as u64;
        if kind == Kind::Tar && (frame_start < 1024 || !frame_start.is_multiple_of(BLOCK as u64)) {
            continue;
        }
        let Some(len) = frame_payload_len(kind, candidate) else {
            continue;
        };
        if len > limit || frame_len(kind, len) != candidate.len() {
            continue;
        }
        let offset = payload_offset(kind);
        if candidate.len() < offset + len {
            continue;
        }
        if frame(kind, &candidate[offset..offset + len]) != candidate {
            continue;
        }
        if kind == Kind::Tar {
            let mut eof = [0u8; 1024];
            r.seek(SeekFrom::Start(frame_start - 1024))?;
            r.read_exact(&mut eof)?;
            if eof.iter().any(|byte| *byte != 0) {
                continue;
            }
        }
        return Ok(Some(frame_location(kind, frame_start, len)));
    }
    Ok(None)
}

fn frame_marker(kind: Kind) -> Vec<u8> {
    match kind {
        Kind::Tar => {
            let mut name = FRAME_NAME.as_bytes().to_vec();
            name.push(0);
            name
        }
        Kind::TarGz => {
            let mut head = vec![0x1F, 0x8B, 8, 8, 0, 0, 0, 0, 0, 0xFF];
            head.extend_from_slice(FRAME_NAME.as_bytes());
            head.push(0);
            head
        }
        Kind::TarXz => {
            const FLAGS: [u8; 2] = [0, 0];
            let mut head = XZ_MAGIC.to_vec();
            head.extend_from_slice(&FLAGS);
            head.extend_from_slice(&crc32(&FLAGS).to_le_bytes());
            head
        }
        Kind::TarZst => ZSTD_SKIPPABLE.to_le_bytes().to_vec(),
    }
}

fn frame_payload_len(kind: Kind, frame: &[u8]) -> Option<usize> {
    match kind {
        Kind::Tar => {
            let field = std::str::from_utf8(frame.get(124..135)?).ok()?;
            usize::from_str_radix(field, 8).ok()
        }
        Kind::TarGz => {
            let at = payload_offset(kind) - 4;
            Some(u16::from_le_bytes(frame.get(at..at + 2)?.try_into().ok()?) as usize)
        }
        Kind::TarXz => match frame.get(24).copied()? {
            0 => Some(0),
            1 => {
                let size = u16::from_be_bytes(frame.get(25..27)?.try_into().ok()?);
                Some(size as usize + 1)
            }
            _ => None,
        },
        Kind::TarZst => {
            let size = u32::from_le_bytes(frame.get(4..8)?.try_into().ok()?) as usize;
            size.checked_sub(ZSTD_TAG.len())
        }
    }
}

fn payload_offset(kind: Kind) -> usize {
    match kind {
        Kind::Tar => BLOCK,
        Kind::TarGz => 10 + FRAME_NAME.len() + 1 + 5,
        Kind::TarXz => 12 + 12 + 3,
        Kind::TarZst => 8 + ZSTD_TAG.len(),
    }
}

fn frame_len(kind: Kind, payload_len: usize) -> usize {
    match kind {
        Kind::Tar => (BLOCK + payload_len).next_multiple_of(BLOCK) + 1024,
        Kind::TarGz => payload_offset(kind) + payload_len + 8,
        Kind::TarXz => {
            let unpadded = if payload_len == 0 {
                12 + 1
            } else {
                12 + 1 + 2 + payload_len + 1
            };
            let block = unpadded.next_multiple_of(4);
            let index_body = 1 + 1 + vli_len(unpadded as u64) + vli_len(payload_len as u64);
            let index = index_body.next_multiple_of(4) + 4;
            12 + block + index + 12
        }
        Kind::TarZst => payload_offset(kind) + payload_len,
    }
}

/// Builds the bytes appended to an archive.
fn frame(kind: Kind, payload: &[u8]) -> Vec<u8> {
    match kind {
        Kind::Tar => tar_frame(payload),
        Kind::TarGz => gzip_frame(payload),
        Kind::TarXz => xz_frame(payload),
        Kind::TarZst => {
            let mut out = ZSTD_SKIPPABLE.to_le_bytes().to_vec();
            let size = (ZSTD_TAG.len() + payload.len()) as u32;
            out.extend_from_slice(&size.to_le_bytes());
            out.extend_from_slice(ZSTD_TAG);
            out.extend_from_slice(payload);
            out
        }
    }
}

fn tar_frame(payload: &[u8]) -> Vec<u8> {
    let mut header = [0u8; BLOCK];
    header[..FRAME_NAME.len()].copy_from_slice(FRAME_NAME.as_bytes());
    let mut text = |at: usize, value: String| {
        header[at..at + value.len()].copy_from_slice(value.as_bytes());
    };
    text(100, "0000644\0".into());
    text(108, "0000000\0".into());
    text(116, "0000000\0".into());
    text(124, format!("{:011o}\0", payload.len()));
    text(136, "00000000000\0".into());
    text(156, "0".into());
    text(257, "ustar\0".into());
    text(263, "00".into());
    header[148..156].fill(b' ');
    let sum: u32 = header.iter().map(|byte| u32::from(*byte)).sum();
    header[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());

    let mut out = header.to_vec();
    out.extend_from_slice(payload);
    out.resize(out.len().next_multiple_of(BLOCK) + 1024, 0);
    out
}

fn gzip_frame(payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0x1F, 0x8B, 8, 8, 0, 0, 0, 0, 0, 0xFF];
    out.extend_from_slice(FRAME_NAME.as_bytes());
    out.push(0);
    out.push(1);
    let len = payload.len() as u16;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&(!len).to_le_bytes());
    out.extend_from_slice(payload);
    out.extend_from_slice(&crc32(payload).to_le_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out
}

fn xz_frame(payload: &[u8]) -> Vec<u8> {
    const FLAGS: [u8; 2] = [0, 0];
    let mut block_header = vec![2, 0, 0x21, 1, 10, 0, 0, 0];
    block_header.extend_from_slice(&crc32(&block_header).to_le_bytes());

    let mut block = block_header;
    if payload.is_empty() {
        block.push(0);
    } else {
        block.push(1);
        let chunk = (payload.len() - 1) as u16;
        block.extend_from_slice(&chunk.to_be_bytes());
        block.extend_from_slice(payload);
        block.push(0);
    }
    let unpadded = block.len() as u64;
    block.resize(block.len().next_multiple_of(4), 0);

    let mut index = vec![0];
    push_vli(&mut index, 1);
    push_vli(&mut index, unpadded);
    push_vli(&mut index, payload.len() as u64);
    index.resize(index.len().next_multiple_of(4), 0);
    index.extend_from_slice(&crc32(&index).to_le_bytes());

    let backward = (index.len() as u32 / 4 - 1).to_le_bytes();
    let mut tail = backward.to_vec();
    tail.extend_from_slice(&FLAGS);

    let mut out = XZ_MAGIC.to_vec();
    out.extend_from_slice(&FLAGS);
    out.extend_from_slice(&crc32(&FLAGS).to_le_bytes());
    out.extend(block);
    out.extend(index);
    out.extend_from_slice(&crc32(&tail).to_le_bytes());
    out.extend(tail);
    out.extend_from_slice(b"YZ");
    out
}

fn push_vli(out: &mut Vec<u8>, mut value: u64) {
    while value >= 0x80 {
        out.push(value as u8 | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

fn vli_len(mut value: u64) -> usize {
    let mut len = 1;
    while value >= 0x80 {
        len += 1;
        value >>= 7;
    }
    len
}

pub(crate) fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = u32::MAX;
    for byte in bytes {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            crc = if crc & 1 == 1 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    const FRAMED: [Kind; 4] = [Kind::Tar, Kind::TarGz, Kind::TarXz, Kind::TarZst];

    fn sample(kind: Kind) -> Vec<u8> {
        match kind {
            Kind::Tar => vec![0; 2048],
            _ => {
                let mut bytes = kind.magic().to_vec();
                bytes.extend_from_slice(&[0x42; 700]);
                bytes
            }
        }
    }

    fn temp(bytes: &[u8], name: &str) -> (std::path::PathBuf, File) {
        let path = std::env::temp_dir().join(format!("significant-{}-{name}", std::process::id()));
        std::fs::write(&path, bytes).unwrap();
        let file = File::options().read(true).write(true).open(&path).unwrap();
        (path, file)
    }

    #[test]
    fn known_crc() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn names_pick_the_longest_suffix() {
        assert_eq!(Kind::from_name("A.TAR.GZ").unwrap().0, Kind::TarGz);
        assert_eq!(Kind::from_name("a.tzst").unwrap().0, Kind::TarZst);
        assert_eq!(Kind::from_name("a.tar").unwrap().0, Kind::Tar);
        assert!(Kind::from_name("a.zip").is_none());
        assert!(Kind::from_name("a.gz").is_none());
    }

    #[test]
    fn every_kind_round_trips_exactly() {
        for (index, kind) in FRAMED.into_iter().enumerate() {
            let original = sample(kind);
            let (path, mut file) = temp(&original, &format!("round{index}"));
            let at = embed_placeholder(kind, &mut file, &[0; 900]).unwrap();
            let store: Vec<u8> = (0..900).map(|n| (n % 251) as u8).collect();
            write_payload(&mut file, &at, &store).unwrap();
            let (payload, found) = read_payload(kind, &mut file).unwrap().unwrap();
            assert_eq!((payload, found), (store, at), "{kind:?}");
            assert!(remove(kind, &mut file).unwrap());
            drop(file);
            assert_eq!(std::fs::read(&path).unwrap(), original, "{kind:?}");
            std::fs::remove_file(path).unwrap();
        }
    }

    #[test]
    fn exclusions_stay_inside_the_file_and_in_order() {
        for kind in FRAMED {
            let mut c = Cursor::new(sample(kind));
            let at = embed_placeholder(kind, &mut c, &[1; 64]).unwrap();
            let len = c.get_ref().len() as u64;
            assert!(
                at.exclusions
                    .windows(2)
                    .all(|pair| pair[0].end <= pair[1].start)
            );
            assert!(at.exclusions.last().unwrap().end <= len, "{kind:?}");
        }
    }

    #[test]
    fn second_embed_is_rejected() {
        for kind in FRAMED {
            let mut c = Cursor::new(sample(kind));
            embed_placeholder(kind, &mut c, b"one").unwrap();
            let error = embed_placeholder(kind, &mut c, b"two").unwrap_err();
            assert!(matches!(error, ArchiveError::AlreadyPresent), "{kind:?}");
        }
    }

    #[test]
    fn oversized_manifest_is_rejected() {
        let mut c = Cursor::new(sample(Kind::TarGz));
        let error = embed_placeholder(Kind::TarGz, &mut c, &vec![0; MAX_PAYLOAD + 1]).unwrap_err();
        assert!(matches!(error, ArchiveError::TooLarge(_)));
    }

    #[test]
    fn wrong_contents_are_rejected() {
        let mut c = Cursor::new(vec![0; 2048]);
        assert!(embed_placeholder(Kind::TarXz, &mut c, b"store").is_err());
        let mut c = Cursor::new(vec![1; 2048]);
        assert!(embed_placeholder(Kind::Tar, &mut c, b"store").is_err());
    }

    #[test]
    fn damaged_frame_is_not_treated_as_a_manifest() {
        for kind in [Kind::TarGz, Kind::TarXz] {
            let mut c = Cursor::new(sample(kind));
            embed_placeholder(kind, &mut c, &[9; 100]).unwrap();
            let last = c.get_ref().len() - 1;
            c.get_mut()[last] ^= 0xFF;
            assert!(read_payload(kind, &mut c).unwrap().is_none(), "{kind:?}");
        }
    }

    #[test]
    fn frame_len_matches_frame_output() {
        let sizes = [
            0,
            1,
            2,
            3,
            4,
            100,
            111,
            112,
            113,
            511,
            512,
            513,
            16384,
            MAX_PAYLOAD,
        ];
        for kind in FRAMED {
            for size in sizes {
                assert_eq!(
                    frame_len(kind, size),
                    frame(kind, &vec![0; size]).len(),
                    "{kind:?} len={size}"
                );
            }
        }
        assert_eq!(
            frame_len(Kind::TarXz, MAX_PAYLOAD + 1),
            frame(Kind::TarXz, &vec![0; MAX_PAYLOAD + 1]).len()
        );
    }

    #[test]
    fn tar_entry_without_preceding_eof_is_not_mistaken_for_signature() {
        let mut archive = vec![0x42; 1024];
        archive.extend_from_slice(&tar_frame(b"ordinary file bytes"));
        assert!(
            read_payload(Kind::Tar, &mut Cursor::new(archive))
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn xz_empty_payload_round_trips() {
        let mut c = Cursor::new(sample(Kind::TarXz));
        let at = embed_placeholder(Kind::TarXz, &mut c, b"").unwrap();
        let (payload, found) = read_payload(Kind::TarXz, &mut c).unwrap().unwrap();
        assert_eq!((payload, found), (Vec::new(), at));
    }
}
