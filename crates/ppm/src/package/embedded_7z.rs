//! The 7-Zip archives an installer executable carries.
//!
//! # Why the architecture decides which one is unpacked
//! A universal installer embeds one complete payload per architecture and picks one when it runs.
//! Unpacking the first archive found installed the ARM64 build of such an application on an x64
//! PC, where it could not start. The installer's own choice is made by its script, which ppm does
//! not run, so the executables inside the archives answer instead: their PE headers name the
//! machine they were built for.

use crate::core::arch::CpuArch;
use crate::core::relpath::RelativePath;
use anyhow::{Context, Result, bail};
use injection::Machine;
use object::ReadRef;
use object::pe::{ImageDosHeader, ImageFileHeader};
use sevenz_rust2::{ArchiveReader, EntryDecision, Password};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;

const SIGNATURE: &[u8] = &[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C];

// 7zFormat.txt "SignatureHeader": the signature, version and start-header CRC take 12 bytes; the
// next header's offset (counted from the end of this 32-byte header) and size follow as u64s.
const SIGNATURE_HEADER_LEN: u64 = 32;
const NEXT_HEADER_OFFSET_AT: usize = 12;
const NEXT_HEADER_SIZE_AT: usize = 20;

const SCAN_BUFFER_LEN: usize = 64 * 1024;

// Why: linkers place the PE header within the first few hundred bytes, after the DOS stub; one
// page leaves ample room without decoding an executable of hundreds of megabytes.
const PE_HEADER_PREFIX_LEN: u64 = 4096;

/// Unpacks the payload of `installer` built for `arch` into `dest_dir`.
///
/// An installer with a single archive offers no choice, so that archive is unpacked as it is.
pub fn extract_for_arch(
    installer: &Path,
    executable: Option<&RelativePath>,
    arch: CpuArch,
    dest_dir: &Path,
) -> Result<()> {
    let archives =
        embedded_archives(installer).with_context(|| format!("Failed to scan '{}'", installer.display()))?;
    let chosen = match archives.as_slice() {
        [] => bail!(
            "'{}' contains no embedded 7-Zip archive; it is not an installer ppm can unpack",
            installer.display()
        ),
        [only] => *only,
        several => {
            let executable = executable.with_context(|| {
                format!(
                    "'{}' holds {} archives, and without an 'executable' in the entry none can be told to be for {arch}",
                    installer.display(),
                    several.len()
                )
            })?;
            select_for_arch(installer, several, executable, arch)?
        }
    };
    sevenz_rust2::decompress(chosen.open(installer)?, dest_dir)
        .with_context(|| format!("7-Zip decompression failed for '{}'", installer.display()))
}

fn select_for_arch(
    installer: &Path,
    archives: &[ArchiveSpan],
    executable: &RelativePath,
    arch: CpuArch,
) -> Result<ArchiveSpan> {
    let mut found = Vec::new();
    for span in archives {
        let machine = executable_machine(span.open(installer)?, executable).with_context(|| {
            format!(
                "Failed to read '{executable}' from the archive at byte {} of '{}'",
                span.start,
                installer.display()
            )
        })?;
        match machine {
            Some(machine) if machine.as_str() == arch.as_str() => return Ok(*span),
            Some(machine) => found.push(machine.as_str()),
            None => {}
        }
    }
    bail!(
        "None of the {} archives in '{}' holds '{executable}' built for {arch}; builds found: [{}]",
        archives.len(),
        installer.display(),
        found.join(", ")
    )
}

/// Where one archive lies inside the installer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ArchiveSpan {
    start: u64,
    length: u64,
}

impl ArchiveSpan {
    fn open(self, installer: &Path) -> Result<SpanReader> {
        let file =
            File::open(installer).with_context(|| format!("Failed to open '{}'", installer.display()))?;
        Ok(SpanReader {
            file,
            span: self,
            position: 0,
        })
    }
}

/// Reads one archive in place, so an installer of hundreds of megabytes is not copied first.
struct SpanReader {
    file: File,
    span: ArchiveSpan,
    position: u64,
}

impl Read for SpanReader {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let remaining = self.span.length.saturating_sub(self.position);
        self.file.seek(SeekFrom::Start(self.span.start + self.position))?;
        let read = (&mut self.file).take(remaining).read(buffer)?;
        self.position += read as u64;
        Ok(read)
    }
}

impl Seek for SpanReader {
    fn seek(&mut self, target: SeekFrom) -> io::Result<u64> {
        let moved = match target {
            SeekFrom::Start(position) => Some(position),
            SeekFrom::End(offset) => self.span.length.checked_add_signed(offset),
            SeekFrom::Current(offset) => self.position.checked_add_signed(offset),
        };
        self.position =
            moved.ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "seek before the archive"))?;
        Ok(self.position)
    }
}

/// Every archive in the file, in order. An archive's own content is skipped, so an archive packed
/// inside a payload is not mistaken for a payload.
fn embedded_archives(installer: &Path) -> io::Result<Vec<ArchiveSpan>> {
    let mut file = File::open(installer)?;
    let file_len = file.metadata()?.len();
    let mut archives = Vec::new();
    let mut from = 0;
    while let Some(start) = find_signature(&mut file, from)? {
        match archive_length(&mut file, start, file_len)? {
            Some(length) => {
                archives.push(ArchiveSpan { start, length });
                from = start + length;
            }
            // The signature bytes also occur by chance, or as data of a program that reads 7z.
            None => from = start + SIGNATURE.len() as u64,
        }
    }
    Ok(archives)
}

fn find_signature(file: &mut File, from: u64) -> io::Result<Option<u64>> {
    file.seek(SeekFrom::Start(from))?;
    let mut buffer = vec![0u8; SCAN_BUFFER_LEN];
    let (mut base, mut filled) = (from, 0);
    loop {
        let read = file.read(&mut buffer[filled..])?;
        if read == 0 {
            return Ok(None);
        }
        filled += read;
        if let Some(index) = buffer[..filled]
            .windows(SIGNATURE.len())
            .position(|bytes| bytes == SIGNATURE)
        {
            return Ok(Some(base + index as u64));
        }
        // A signature may straddle two reads, so its possible beginning is carried over.
        let carried = filled.min(SIGNATURE.len() - 1);
        buffer.copy_within(filled - carried..filled, 0);
        base += (filled - carried) as u64;
        filled = carried;
    }
}

/// The length the signature header at `start` declares, or `None` when it describes no archive
/// that fits in the file.
fn archive_length(file: &mut File, start: u64, file_len: u64) -> io::Result<Option<u64>> {
    if file_len - start < SIGNATURE_HEADER_LEN {
        return Ok(None);
    }
    let mut header = [0u8; SIGNATURE_HEADER_LEN as usize];
    file.seek(SeekFrom::Start(start))?;
    file.read_exact(&mut header)?;
    let field = |at: usize| {
        u64::from_le_bytes(
            header[at..at + 8]
                .try_into()
                .expect("invariant: the slice is 8 bytes long"),
        )
    };
    let (offset, size) = (field(NEXT_HEADER_OFFSET_AT), field(NEXT_HEADER_SIZE_AT));
    Ok(SIGNATURE_HEADER_LEN
        .checked_add(offset)
        .and_then(|length| length.checked_add(size))
        .filter(|&length| size > 0 && length <= file_len - start))
}

/// The machine `executable` was built for, or `None` when the archive does not hold it or it is
/// for a machine ppm does not support.
fn executable_machine(archive: SpanReader, executable: &RelativePath) -> Result<Option<Machine>> {
    let mut reader = ArchiveReader::new(archive, Password::empty())?;
    let mut prefix = None;
    reader.for_each_entries_with_decision(|entry, content| {
        if !names_executable(entry.name(), executable) {
            return Ok(EntryDecision::Continue);
        }
        let mut bytes = Vec::new();
        content.take(PE_HEADER_PREFIX_LEN).read_to_end(&mut bytes)?;
        prefix = Some(bytes);
        Ok(EntryDecision::Stop)
    })?;
    prefix.map_or(Ok(None), |bytes| image_machine(&bytes))
}

/// Whether an entry is the declared executable, at the archive's root or below a wrapper folder.
fn names_executable(entry: &str, executable: &RelativePath) -> bool {
    let normalized = |path: &str| path.replace('\\', "/").to_lowercase();
    let (entry, executable) = (normalized(entry), normalized(&executable.to_string()));
    entry
        .strip_suffix(&executable)
        .is_some_and(|folder| folder.is_empty() || folder.ends_with('/'))
}

fn image_machine(image: &[u8]) -> Result<Option<Machine>> {
    const PE_SIGNATURE_LEN: u64 = 4;
    let dos = ImageDosHeader::parse(image).context("The executable is not a PE image")?;
    let header_at = u64::from(dos.nt_headers_offset()) + PE_SIGNATURE_LEN;
    let Ok(header) = image.read_at::<ImageFileHeader>(header_at) else {
        bail!("The executable's PE header lies beyond its first {PE_HEADER_PREFIX_LEN} bytes");
    };
    Ok(Machine::from_image_machine(
        header.machine.get(object::LittleEndian).0,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use sevenz_rust2::{ArchiveEntry, ArchiveWriter};
    use std::io::Cursor;

    const AMD64: u16 = 0x8664;
    const ARM64: u16 = 0xAA64;

    /// The headers of a PE image for `machine`: a DOS header whose `e_lfanew` (at 0x3C) points
    /// right behind it, the PE signature, and the COFF header, which starts with the machine.
    fn executable_for(machine: u16) -> Vec<u8> {
        let mut image = vec![0u8; 0x40];
        image[..2].copy_from_slice(b"MZ");
        image[0x3C] = 0x40;
        image.extend_from_slice(b"PE\0\0");
        image.extend_from_slice(&machine.to_le_bytes());
        image.resize(0x200, 0);
        image
    }

    fn archive(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut writer = ArchiveWriter::new(Cursor::new(Vec::new())).expect("writer");
        for (name, content) in entries {
            writer
                .push_archive_entry(ArchiveEntry::new_file(name), Some(Cursor::new(content.to_vec())))
                .expect("entry");
        }
        writer.finish().expect("finish").into_inner()
    }

    /// An installer: a stub, holding stray signature bytes as an unpacking stub does, then the
    /// archives with padding between them.
    fn installer(dir: &Path, archives: &[Vec<u8>]) -> std::path::PathBuf {
        let mut bytes = b"MZ stub ".to_vec();
        bytes.extend_from_slice(SIGNATURE);
        bytes.resize(1000, 0xFF);
        for archive in archives {
            bytes.extend_from_slice(archive);
            bytes.extend_from_slice(&[0u8; 7]);
        }
        let path = dir.join("setup.exe");
        std::fs::write(&path, bytes).expect("write installer");
        path
    }

    fn app_exe() -> RelativePath {
        RelativePath::try_from("App.exe".to_string()).expect("invariant: literal is relative")
    }

    /// Regression: the first archive won, so an x64 PC received the ARM64 build.
    #[test]
    fn a_universal_installer_yields_the_build_for_the_requested_architecture() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (arm64, x64) = (executable_for(ARM64), executable_for(AMD64));
        let setup = installer(
            dir.path(),
            &[
                archive(&[("LICENSE", b"text"), ("App.exe", &arm64)]),
                archive(&[("LICENSE", b"text"), ("App.exe", &x64)]),
            ],
        );

        for (arch, expected) in [(CpuArch::X64, &x64), (CpuArch::Arm64, &arm64)] {
            let dest = dir.path().join(arch.as_str());
            extract_for_arch(&setup, Some(&app_exe()), arch, &dest).expect("extract");
            assert_eq!(&std::fs::read(dest.join("App.exe")).expect("read"), expected);
        }
    }

    #[test]
    fn a_universal_installer_without_the_requested_architecture_is_refused() {
        let dir = tempfile::tempdir().expect("tempdir");
        let x64 = executable_for(AMD64);
        let setup = installer(
            dir.path(),
            &[archive(&[("helper.dll", b"x")]), archive(&[("App.exe", &x64)])],
        );

        let error = extract_for_arch(&setup, Some(&app_exe()), CpuArch::Arm64, &dir.path().join("out"))
            .expect_err("no arm64 build")
            .to_string();
        assert!(error.contains("built for arm64"), "{error}");
        assert!(error.contains("[x64]"), "{error}");
    }

    /// An archive packed inside the only payload is content, not a second payload to choose from.
    #[test]
    fn an_archive_inside_the_payload_is_not_a_candidate() {
        let dir = tempfile::tempdir().expect("tempdir");
        let nested = archive(&[("App.exe", &executable_for(ARM64))]);
        let mut writer = ArchiveWriter::new(Cursor::new(Vec::new())).expect("writer");
        writer.set_content_methods(vec![sevenz_rust2::EncoderMethod::COPY.into()]);
        for (name, content) in [("App.exe", executable_for(AMD64)), ("extras.7z", nested)] {
            writer
                .push_archive_entry(ArchiveEntry::new_file(name), Some(Cursor::new(content)))
                .expect("entry");
        }
        let payload = writer.finish().expect("finish").into_inner();
        let setup = installer(dir.path(), &[payload]);

        assert_eq!(embedded_archives(&setup).expect("scan").len(), 1);
    }
}
