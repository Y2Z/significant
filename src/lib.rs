//! Sign and verify files in place, using C2PA where it defines a format
//! and appended frames for TAR-family archives.
use std::fs::{self, File};
use std::io::{self, Read, Seek as _, Write as _};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use c2pa::{
    Builder, CallbackSigner, Context, HashRange, Reader, Settings, SigningAlg, ValidationState,
};
use serde_json::{Value, json};

pub mod archive;
pub mod keys;
mod paths;
pub mod riff;
pub mod trust;

pub use keys::{DeviceKey, FileKey};
pub use trust::{Added, Removed, Trust};

const RAW_STORE_MIME: &str = "application/c2pa";
const DOCX_MIME: &str = "application/vnd.openxmlformats-officedocument.wordprocessingml.document";
const PPTX_MIME: &str = "application/vnd.openxmlformats-officedocument.presentationml.presentation";

/// Default C2PA digital source type used when capture provenance is unknown.
pub const DIGITAL_SOURCE_UNKNOWN: &str = "http://c2pa.org/digitalsourcetype/unknown";
/// IPTC digital source type for direct camera capture.
pub const DIGITAL_SOURCE_CAPTURE: &str =
    "http://cv.iptc.org/newscodes/digitalsourcetype/digitalCapture";

// Self-issued device certificates are not on a trust list, so a strict check
// straight after signing could reject them. `verify` still validates files.
const UNTRUSTED_SIGNER: &str = "signingCredential.untrusted";
const TRUSTED_SIGNER: &str = "signingCredential.trusted";
const VALIDATED_SIGNATURE: &str = "claimSignature.validated";
// c2pa has no handler for these containers, so it cannot locate the manifest
// and reports this failure. `verify` performs the location check itself.
const NO_HANDLER_LOCATION: &str = "data hash exclusion does not match the manifest location";

const SCAN_CHUNK: usize = 1 << 20;

const SIGNING_SETTINGS: &str = "[verify]\nverify_after_sign = false\n";

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("C2PA error: {0}")]
    C2pa(#[from] c2pa::Error),
    #[error(transparent)]
    Archive(#[from] archive::ArchiveError),
    #[error(transparent)]
    Riff(#[from] riff::RiffError),
    #[error("{0} can be verified, but this file type cannot be signed or changed")]
    ReadOnlyFormat(PathBuf),
    #[error("could not remove the manifest from {0}; the file was not changed")]
    ManifestNotRemoved(PathBuf),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("unsupported file type: {0}")]
    UnsupportedFormat(PathBuf),
    #[error("{0} is already signed; run unsign first")]
    AlreadySigned(PathBuf),
    #[error("manifest file {0} already exists; use --force to replace it or --discard to skip it")]
    ManifestExists(PathBuf),
    #[error("manifest does not match {path}: {problems}")]
    ManifestMismatch { path: PathBuf, problems: String },
    #[error("manifest in {0} is not stored as one contiguous block")]
    ManifestFragmented(PathBuf),
    #[error("manifest bytes appear more than once in {0}")]
    ManifestAmbiguous(PathBuf),
    #[error("no signing key in {dir}; run `significant keygen` ({source})")]
    KeyMissing { dir: PathBuf, source: io::Error },
    #[error("a signing key already exists in {0}; use --force to replace it")]
    KeyExists(PathBuf),
    #[error("key error: {0}")]
    Key(String),
    #[error("trust error: {0}")]
    Trust(String),
}

pub type Result<T> = std::result::Result<T, Error>;

/// Returns the custom archive carrier for formats `c2pa` has no handler for.
fn carrier(path: &Path) -> Option<archive::Kind> {
    file_name(path)
        .and_then(archive::Kind::from_name)
        .map(|(kind, _)| kind)
}

fn file_name(path: &Path) -> Option<&str> {
    path.file_name().and_then(|name| name.to_str())
}

/// Outcome of `verify`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verification {
    /// True when the content and signature pass validation.
    pub intact: bool,
    /// True when the content is intact and the signer is a trusted device or
    /// chains to a trusted authority. Always false for a file that failed.
    pub trusted: bool,
    /// SHA-256 of the signing certificate. Use this to identify a signer.
    pub fingerprint: Option<String>,
    /// Name in the certificate. Anyone can write any name in a certificate,
    /// so this means nothing unless `trusted` is true.
    pub claimed_name: Option<String>,
    /// RFC 3161 signing timestamp recorded in the manifest, if present.
    pub timestamp: Option<String>,
    pub problems: Vec<String>,
    pub report: String,
}

/// Options controlling the manifest produced by [`sign_with`].
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SignOptions {
    /// Manifest title. When `None` (and `omit_title` is `false`), defaults to
    /// the file name.
    pub title: Option<String>,
    /// Omit the `title` field so local filenames are not embedded.
    pub omit_title: bool,
    /// C2PA / IPTC digital source type URI. Defaults to [`DIGITAL_SOURCE_UNKNOWN`].
    pub digital_source_type: Option<String>,
    /// Claim generator name. Defaults to `"significant"`.
    pub claim_generator_name: Option<String>,
    /// Claim generator version. Defaults to the crate version.
    pub claim_generator_version: Option<String>,
    /// Additional C2PA assertions as `(label, data)` pairs.
    pub extra_assertions: Vec<(String, Value)>,
    /// Optional RFC 3161 Time Stamp Authority URL.
    pub tsa_url: Option<String>,
    /// Optional COSE signature reservation size in bytes (useful for large
    /// hardware-attested certificate chains or TSA responses).
    pub reserve_size: Option<usize>,
}

impl SignOptions {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_title(mut self, title: impl Into<String>) -> Self {
        self.title = Some(title.into());
        self.omit_title = false;
        self
    }

    pub fn without_title(mut self) -> Self {
        self.title = None;
        self.omit_title = true;
        self
    }

    pub fn with_digital_source_type(mut self, uri: impl Into<String>) -> Self {
        self.digital_source_type = Some(uri.into());
        self
    }

    pub fn with_claim_generator(
        mut self,
        name: impl Into<String>,
        version: impl Into<String>,
    ) -> Self {
        self.claim_generator_name = Some(name.into());
        self.claim_generator_version = Some(version.into());
        self
    }

    pub fn with_assertion(mut self, label: impl Into<String>, data: Value) -> Self {
        self.extra_assertions.push((label.into(), data));
        self
    }

    pub fn with_tsa_url(mut self, url: impl Into<String>) -> Self {
        self.tsa_url = Some(url.into());
        self
    }

    pub fn with_reserve_size(mut self, bytes: usize) -> Self {
        self.reserve_size = Some(bytes);
        self
    }
}

/// Signs `path` in place using default options. The file changes only if signing succeeds.
pub fn sign(path: &Path, key: Arc<dyn DeviceKey>) -> Result<()> {
    sign_with(path, key, &SignOptions::default())
}

/// Signs `path` in place with custom manifest and signer options.
/// The file changes only if signing succeeds.
pub fn sign_with(path: &Path, key: Arc<dyn DeviceKey>, options: &SignOptions) -> Result<()> {
    let format = writable_type(path)?;
    if is_signed(path)? {
        return Err(Error::AlreadySigned(path.to_path_buf()));
    }
    let dest = target_path(path)?;
    let context = signing_context(key, options)?;
    let mut builder = Builder::from_shared_context(&context)
        .with_definition(definition(path, format, options))?;
    let output = tempfile::NamedTempFile::new_in(parent(&dest))?;

    if let Some(carrier) = carrier(path) {
        fs::copy(&dest, output.path())?;
        let mut file = File::options().read(true).write(true).open(output.path())?;
        sign_custom(&mut builder, carrier, format, &mut file, hash_ranges)?;
    } else {
        let mut source = File::open(&dest)?;
        let mut target = File::options().read(true).write(true).open(output.path())?;
        builder.save_to_stream(format, &mut source, &mut target)?;
        target.sync_all()?;
    }
    replace(output, &dest)
}

fn hash_ranges(ranges: &[Range<u64>]) -> Vec<HashRange> {
    ranges
        .iter()
        .map(|range| HashRange::new(range.start, range.end - range.start))
        .collect()
}

/// Embeds a signed manifest in a format without a c2pa handler. `exclusions`
/// maps the bytes that depend on the manifest to the ranges left out of the
/// hash.
fn sign_custom(
    builder: &mut Builder,
    carrier: archive::Kind,
    format: &str,
    file: &mut File,
    exclusions: impl Fn(&[Range<u64>]) -> Vec<HashRange>,
) -> Result<()> {
    let placeholder = builder.placeholder(RAW_STORE_MIME)?;
    let at = archive::embed_placeholder(carrier, file, &placeholder)?;
    builder.set_data_hash_exclusions(exclusions(&at.exclusions))?;
    file.rewind()?;
    builder.update_hash_from_stream(format, &mut *file)?;
    let store = builder.sign_embeddable(RAW_STORE_MIME)?;
    archive::write_payload(file, &at, &store)?;
    file.sync_all()?;
    Ok(())
}

/// Checks `path` with nothing trusted. Returns `None` when it carries no
/// manifest.
pub fn verify(path: &Path) -> Result<Option<Verification>> {
    verify_with(path, &Trust::default())
}

/// Checks `path` against a trust list. Returns `None` when it carries no
/// manifest.
pub fn verify_with(path: &Path, trust: &Trust) -> Result<Option<Verification>> {
    let format = media_type(path)?;
    let context = verifying_context(trust)?;
    let reader = Reader::from_shared_context(&context);
    let mut file = File::open(path)?;
    let mut expected = None;
    let reader = if let Some(carrier) = carrier(path) {
        let Some((store, at)) = archive::read_payload(carrier, &mut file)? else {
            return Ok(None);
        };
        expected = Some(at.exclusions);
        file.rewind()?;
        reader.with_manifest_data_and_stream(&store, format, &mut file)?
    } else {
        match reader.with_stream(format, &mut file) {
            Ok(reader) => reader,
            Err(c2pa::Error::JumbfNotFound) => return Ok(None),
            Err(error) => return Err(error.into()),
        }
    };

    let state = reader.validation_state();
    let report = reader.json();
    let parsed: Value = serde_json::from_str(&report)?;
    let fingerprint = reader
        .active_manifest()
        .and_then(|manifest| manifest.signature_info())
        .map(|info| trust::fingerprint(info.cert_chain().as_bytes()))
        .transpose()?;
    let trusted = state == ValidationState::Trusted
        || has_success(&parsed, TRUSTED_SIGNER)
        || fingerprint
            .as_deref()
            .is_some_and(|id| trust.has_device(id));
    let mut problems = problems(&parsed);
    problems.retain(|problem| !problem.starts_with(UNTRUSTED_SIGNER));
    let intact = match &expected {
        None => state != ValidationState::Invalid,
        Some(ranges) => {
            problems.retain(|problem| !problem.contains(NO_HANDLER_LOCATION));
            if !parsed["validation_results"]["activeManifest"].is_object() {
                problems.push("missing C2PA validation results".to_owned());
            }
            if !has_success(&parsed, VALIDATED_SIGNATURE) {
                problems.push("claim signature was not validated".to_owned());
            }
            let detailed: Value = serde_json::from_str(&reader.detailed_json())?;
            if !exclusions_are_exactly(&detailed, ranges) {
                problems.push("hash exclusion is not exactly the manifest location".to_owned());
            }
            problems.is_empty()
        }
    };

    Ok(Some(Verification {
        intact,
        trusted: trusted && intact,
        fingerprint,
        claimed_name: claimed_name(&parsed),
        timestamp: signature_time(&parsed),
        problems,
        report,
    }))
}

/// A signed exclusion wider than the manifest would leave content unprotected.
fn exclusions_are_exactly(detailed: &Value, expected: &[Range<u64>]) -> bool {
    let Some(label) = detailed["active_manifest"].as_str() else {
        return false;
    };
    let Some(assertions) = detailed["manifests"][label]["assertion_store"].as_object() else {
        return false;
    };
    let mut hashes = assertions
        .iter()
        .filter(|(name, _)| name.starts_with("c2pa.hash.data"));
    let (Some((_, hash)), None) = (hashes.next(), hashes.next()) else {
        return false;
    };
    let Some(exclusions) = hash["exclusions"].as_array() else {
        return false;
    };
    exclusions.len() == expected.len()
        && exclusions.iter().zip(expected).all(|(exclusion, range)| {
            exclusion["start"].as_u64() == Some(range.start)
                && exclusion["length"].as_u64() == Some(range.end - range.start)
        })
}

/// Returns the byte ranges the manifest occupies, or `None` if there is none.
///
/// Joining these ranges yields the raw manifest bytes. A hasher that skips
/// them ignores the manifest payload, though the result is not the hash of
/// the original unsigned file: container bytes around the manifest (including
/// archive framing) remain, and signing may adjust container fields.
///
/// The ranges come from the file and are not themselves proof of anything.
/// Run [`verify`] before relying on them.
pub fn manifest_ranges(path: &Path) -> Result<Option<Vec<Range<u64>>>> {
    let format = media_type(path)?;
    let mut file = File::open(path)?;
    if let Some(carrier) = carrier(path) {
        return Ok(archive::read_payload(carrier, &mut file)?.map(|(_, at)| vec![at.payload]));
    }

    let store = match c2pa::jumbf_io::load_jumbf_from_stream(format, &mut file) {
        Ok(store) => store,
        Err(c2pa::Error::JumbfNotFound) => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    file.rewind()?;
    let found = find_occurrences(&mut file, &store, 2, SCAN_CHUNK)?;
    match found.as_slice() {
        [] => Err(Error::ManifestFragmented(path.to_path_buf())),
        [start] => {
            let manifest = *start..start + store.len() as u64;
            Ok(Some(vec![manifest]))
        }
        _ => Err(Error::ManifestAmbiguous(path.to_path_buf())),
    }
}

/// Finds up to `limit` offsets of `needle` without loading the whole file.
fn find_occurrences<R: Read>(
    reader: &mut R,
    needle: &[u8],
    limit: usize,
    chunk_size: usize,
) -> io::Result<Vec<u64>> {
    let mut found = Vec::new();
    if needle.is_empty() || limit == 0 {
        return Ok(found);
    }
    let len = needle.len();
    let last = len - 1;
    let mut shift = [len; 256];
    for (index, &byte) in needle[..last].iter().enumerate() {
        shift[usize::from(byte)] = last - index;
    }

    let mut chunk = vec![0; chunk_size];
    let mut window = Vec::new();
    let mut window_start = 0u64;
    loop {
        let read = reader.read(&mut chunk)?;
        if read == 0 {
            return Ok(found);
        }
        window.extend_from_slice(&chunk[..read]);
        if window.len() >= len {
            let end = window.len() - len;
            let mut position = 0;
            while position <= end {
                let tail = window[position + last];
                if tail == needle[last] && window[position..position + last] == needle[..last] {
                    found.push(window_start + position as u64);
                    if found.len() == limit {
                        return Ok(found);
                    }
                    position += 1;
                } else {
                    position += shift[usize::from(tail)];
                }
            }
        }
        // Keep just enough to match across the next chunk boundary.
        let discard = window.len().saturating_sub(last);
        window.drain(..discard);
        window_start += discard as u64;
    }
}

/// Default manifest location: `video.mp4` becomes `video.mp4.c2pa`.
pub fn sidecar_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".c2pa");
    PathBuf::from(name)
}

/// Removes the manifest. Returns `false` if the file had none.
///
/// With `manifest_out`, the manifest is saved there before the file changes,
/// so `restore` can put it back. An existing manifest file is kept unless
/// `overwrite` is set.
pub fn unsign(path: &Path, manifest_out: Option<&Path>, overwrite: bool) -> Result<bool> {
    let format = writable_type(path)?;
    if !is_signed(path)? {
        return Ok(false);
    }
    let dest = target_path(path)?;
    let saved = if let Some(out) = manifest_out {
        if out.exists() && !overwrite {
            return Err(Error::ManifestExists(out.to_path_buf()));
        }
        let mut temp = tempfile::NamedTempFile::new_in(parent(out))?;
        temp.write_all(&read_store(path, format)?)?;
        temp.as_file().sync_all()?;
        Some((temp, out))
    } else {
        None
    };

    let output = temp_beside(path, &dest)?;
    fs::copy(&dest, output.path())?;
    if let Some(carrier) = carrier(path) {
        let mut file = File::options().read(true).write(true).open(output.path())?;
        archive::remove(carrier, &mut file)?;
        file.sync_all()?;
    } else if is_riff(format) {
        let mut file = File::options().read(true).write(true).open(output.path())?;
        riff::remove_manifest(&mut file)?;
        file.sync_all()?;
    } else {
        c2pa::jumbf_io::remove_jumbf_from_file(output.path())?;
        File::options()
            .write(true)
            .open(output.path())?
            .sync_all()?;
    }

    // A signature left behind could identify someone who asked to remove it.
    if is_signed(output.path())? {
        return Err(Error::ManifestNotRemoved(path.to_path_buf()));
    }
    if let Some((temp, out)) = saved {
        let persisted = if overwrite {
            temp.persist(out)
        } else {
            temp.persist_noclobber(out)
        };
        persisted.map_err(|e| {
            if !overwrite && e.error.kind() == io::ErrorKind::AlreadyExists {
                Error::ManifestExists(out.to_path_buf())
            } else {
                Error::Io(e.error)
            }
        })?;
    }
    replace(output, &dest)?;
    Ok(true)
}

/// Puts a saved manifest back. `path` changes only if the result verifies.
pub fn restore(path: &Path, manifest: &Path) -> Result<()> {
    let format = writable_type(path)?;
    if is_signed(path)? {
        return Err(Error::AlreadySigned(path.to_path_buf()));
    }
    let dest = target_path(path)?;
    let store = fs::read(manifest)?;
    let output = temp_beside(path, &dest)?;
    if let Some(carrier) = carrier(path) {
        fs::copy(&dest, output.path())?;
        let mut file = File::options().read(true).write(true).open(output.path())?;
        archive::embed_placeholder(carrier, &mut file, &store)?;
        file.sync_all()?;
    } else {
        let mut source = File::open(&dest)?;
        let mut target = File::options().read(true).write(true).open(output.path())?;
        c2pa::jumbf_io::save_jumbf_to_stream(format, &mut source, &mut target, &store)?;
        target.sync_all()?;
    }

    match verify(output.path())? {
        Some(result) if result.intact => replace(output, &dest),
        Some(result) => Err(Error::ManifestMismatch {
            path: path.to_path_buf(),
            problems: result.problems.join("; "),
        }),
        None => Err(Error::ManifestMismatch {
            path: path.to_path_buf(),
            problems: "no manifest found after embedding".to_owned(),
        }),
    }
}

// c2pa's file removal leaves the manifest in these formats.
fn is_riff(format: &str) -> bool {
    matches!(format, "audio/wav" | "video/msvideo" | "image/webp")
}

fn read_store(path: &Path, format: &str) -> Result<Vec<u8>> {
    let mut file = File::open(path)?;
    if let Some(carrier) = carrier(path) {
        return Ok(archive::read_payload(carrier, &mut file)?
            .ok_or(c2pa::Error::JumbfNotFound)?
            .0);
    }
    Ok(c2pa::jumbf_io::load_jumbf_from_stream(format, &mut file)?)
}

/// c2pa picks its handler from the extension, so the copy keeps it.
fn temp_beside(path: &Path, dest: &Path) -> Result<tempfile::NamedTempFile> {
    let suffix = match file_name(path).and_then(archive::Kind::from_name) {
        Some((_, suffix)) => suffix.to_owned(),
        None => format!(
            ".{}",
            path.extension().unwrap_or_default().to_string_lossy()
        ),
    };
    Ok(tempfile::Builder::new()
        .suffix(&suffix)
        .tempfile_in(parent(dest))?)
}

fn is_signed(path: &Path) -> Result<bool> {
    let format = media_type(path)?;
    let mut file = File::open(path)?;
    if let Some(carrier) = carrier(path) {
        return Ok(archive::read_payload(carrier, &mut file)?.is_some());
    }
    match c2pa::jumbf_io::load_jumbf_from_stream(format, &mut file) {
        Ok(_) => Ok(true),
        Err(c2pa::Error::JumbfNotFound) => Ok(false),
        Err(error) => Err(error.into()),
    }
}

fn verifying_context(trust: &Trust) -> Result<Arc<Context>> {
    let Some(authorities) = trust.authorities() else {
        return Ok(Context::new().into_shared());
    };
    let settings = Settings::new().with_json(
        &json!({
            "trust": {
                "anchors": [{
                    "trust_kind": "manifest",
                    "trust_anchors": authorities,
                }]
            }
        })
        .to_string(),
    )?;
    Ok(Context::new().with_settings(settings)?.into_shared())
}

fn signing_context(key: Arc<dyn DeviceKey>, options: &SignOptions) -> Result<Arc<Context>> {
    let chain = key.certificate_chain_pem().to_vec();
    let callback = move |_context: *const (), data: &[u8]| {
        key.sign_es256(data)
            .map(|signature| signature.to_vec())
            .map_err(|e| c2pa::Error::OtherError(e.to_string().into()))
    };
    let mut signer = CallbackSigner::new(callback, SigningAlg::Es256, chain);
    if let Some(url) = &options.tsa_url {
        signer = signer.set_tsa_url(url.as_str());
    }
    if let Some(size) = options.reserve_size {
        signer.reserve_size = size;
    }
    let settings = Settings::new().with_toml(SIGNING_SETTINGS)?;
    Ok(Context::new()
        .with_settings(settings)?
        .with_signer(signer)
        .into_shared())
}

fn definition(path: &Path, format: &str, options: &SignOptions) -> String {
    let mut assertions = vec![json!({
        "label": "c2pa.actions",
        "data": { "actions": [{
            "action": "c2pa.created",
            "digitalSourceType": options
                .digital_source_type
                .as_deref()
                .unwrap_or(DIGITAL_SOURCE_UNKNOWN),
        }] },
    })];
    for (label, data) in &options.extra_assertions {
        assertions.push(json!({
            "label": label,
            "data": data,
        }));
    }

    let mut manifest = serde_json::Map::new();
    if !options.omit_title {
        let title = options
            .title
            .clone()
            .or_else(|| path.file_name().map(|n| n.to_string_lossy().into_owned()));
        if let Some(title) = title {
            manifest.insert("title".to_owned(), Value::String(title));
        }
    }
    manifest.insert("format".to_owned(), Value::String(format.to_owned()));
    manifest.insert(
        "claim_generator_info".to_owned(),
        json!([{
            "name": options
                .claim_generator_name
                .as_deref()
                .unwrap_or("significant"),
            "version": options
                .claim_generator_version
                .as_deref()
                .unwrap_or(env!("CARGO_PKG_VERSION")),
        }]),
    );
    manifest.insert("assertions".to_owned(), Value::Array(assertions));
    Value::Object(manifest).to_string()
}

fn claimed_name(report: &Value) -> Option<String> {
    let label = report["active_manifest"].as_str()?;
    report["manifests"][label]["signature_info"]["common_name"]
        .as_str()
        .map(str::to_owned)
}

fn signature_time(report: &Value) -> Option<String> {
    let label = report["active_manifest"].as_str()?;
    report["manifests"][label]["signature_info"]["time"]
        .as_str()
        .map(str::to_owned)
}

fn has_success(report: &Value, code: &str) -> bool {
    report["validation_results"]["activeManifest"]["success"]
        .as_array()
        .is_some_and(|items| items.iter().any(|item| item["code"] == code))
}

fn problems(report: &Value) -> Vec<String> {
    let active = report["validation_results"]["activeManifest"]["failure"]
        .as_array()
        .into_iter()
        .flatten();
    let ingredients = report["validation_results"]["ingredientDeltas"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|delta| delta["validationDeltas"]["failure"].as_array())
        .flatten();
    active
        .chain(ingredients)
        .map(
            |item| match (item["code"].as_str(), item["explanation"].as_str()) {
                (Some(code), Some(text)) => format!("{code}: {text}"),
                (Some(code), None) => code.to_owned(),
                _ => item.to_string(),
            },
        )
        .collect()
}

/// Returns `true` when `path` has a file extension `significant` can verify.
pub fn is_supported(path: &Path) -> bool {
    media_type(path).is_ok()
}

/// Returns `true` when `path` can be signed, unsigned, or restored.
pub fn is_writable(path: &Path) -> bool {
    writable_type(path).is_ok()
}

/// c2pa reads camera RAW manifests but has no writer for these types.
fn writable_type(path: &Path) -> Result<&'static str> {
    let format = media_type(path)?;
    if matches!(format, "image/x-sony-arw" | "image/x-nikon-nef") {
        return Err(Error::ReadOnlyFormat(path.to_path_buf()));
    }
    Ok(format)
}

fn media_type(path: &Path) -> Result<&'static str> {
    if let Some((kind, _)) = file_name(path).and_then(archive::Kind::from_name) {
        return Ok(kind.media_type());
    }
    let extension = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    match extension.as_deref() {
        Some("mp4" | "m4v") => Ok("video/mp4"),
        Some("mov") => Ok("video/quicktime"),
        Some("png") => Ok("image/png"),
        Some("jpg" | "jpeg") => Ok("image/jpeg"),
        Some("mp3") => Ok("audio/mpeg"),
        Some("m4a") => Ok("audio/mp4"),
        Some("wav") => Ok("audio/wav"),
        Some("flac") => Ok("audio/flac"),
        Some("avi") => Ok("video/msvideo"),
        Some("heic") => Ok("image/heic"),
        Some("heif") => Ok("image/heif"),
        Some("avif") => Ok("image/avif"),
        Some("webp") => Ok("image/webp"),
        Some("gif") => Ok("image/gif"),
        Some("tif" | "tiff") => Ok("image/tiff"),
        Some("dng") => Ok("image/x-adobe-dng"),
        Some("arw") => Ok("image/x-sony-arw"),
        Some("nef") => Ok("image/x-nikon-nef"),
        Some("jxl") => Ok("image/jxl"),
        Some("svg") => Ok("image/svg+xml"),
        Some("pdf") => Ok("application/pdf"),
        Some("zip") => Ok("application/zip"),
        Some("epub") => Ok("application/epub+zip"),
        Some("docx") => Ok(DOCX_MIME),
        Some("xlsx") => Ok("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"),
        Some("pptx") => Ok(PPTX_MIME),
        Some("docm") => Ok("application/vnd.ms-word.document.macroenabled.12"),
        Some("xlsm") => Ok("application/vnd.ms-excel.sheet.macroenabled.12"),
        Some("pptm") => Ok("application/vnd.ms-powerpoint.presentation.macroenabled.12"),
        Some("odt") => Ok("application/vnd.oasis.opendocument.text"),
        Some("ods") => Ok("application/vnd.oasis.opendocument.spreadsheet"),
        Some("odp") => Ok("application/vnd.oasis.opendocument.presentation"),
        Some("odg") => Ok("application/vnd.oasis.opendocument.graphics"),
        Some("ott") => Ok("application/vnd.oasis.opendocument.text-template"),
        Some("ots") => Ok("application/vnd.oasis.opendocument.spreadsheet-template"),
        Some("otp") => Ok("application/vnd.oasis.opendocument.presentation-template"),
        Some("otg") => Ok("application/vnd.oasis.opendocument.graphics-template"),
        Some("oxps") => Ok("application/oxps"),
        _ => Err(Error::UnsupportedFormat(path.to_path_buf())),
    }
}

fn parent(path: &Path) -> &Path {
    match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    }
}

fn target_path(path: &Path) -> io::Result<PathBuf> {
    if fs::symlink_metadata(path)?.file_type().is_symlink() {
        fs::canonicalize(path)
    } else {
        Ok(path.to_path_buf())
    }
}

fn replace(output: tempfile::NamedTempFile, path: &Path) -> Result<()> {
    let meta = fs::metadata(path)?;
    fs::set_permissions(output.path(), meta.permissions())?;
    if let Ok(modified) = meta.modified()
        && let Ok(file) = File::options().write(true).open(output.path())
    {
        let _ = file.set_modified(modified);
    }
    output.persist(path).map_err(|e| Error::Io(e.error))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_tar() -> Vec<u8> {
        let mut tar = vec![0x42; 1024];
        tar.extend_from_slice(&[0; 1024]);
        tar
    }

    /// Signs like a dishonest key holder choosing their own exclusions.
    fn signed_with(
        exclusions: impl Fn(&Range<u64>) -> Vec<HashRange>,
    ) -> (tempfile::TempDir, PathBuf, u64) {
        let exclusions = move |ranges: &[Range<u64>]| exclusions(&ranges[0]);
        let dir = tempfile::tempdir().unwrap();
        let keys = dir.path().join("keys");
        keys::generate(&keys, false).unwrap();
        let key: Arc<dyn DeviceKey> = Arc::new(FileKey::load(&keys).unwrap());
        let path = dir.path().join("sample.tar");
        let original = sample_tar();
        fs::write(&path, &original).unwrap();

        let format = archive::Kind::Tar.media_type();
        let options = SignOptions::default();
        let context = signing_context(key, &options).unwrap();
        let mut builder = Builder::from_shared_context(&context)
            .with_definition(definition(&path, format, &options))
            .unwrap();
        let mut file = File::options().read(true).write(true).open(&path).unwrap();
        sign_custom(
            &mut builder,
            archive::Kind::Tar,
            format,
            &mut file,
            exclusions,
        )
        .unwrap();
        (dir, path, 100)
    }

    fn honest(range: &Range<u64>) -> Vec<HashRange> {
        vec![HashRange::new(range.start, range.end - range.start)]
    }

    fn flip(path: &Path, offset: u64) {
        let mut bytes = fs::read(path).unwrap();
        bytes[offset as usize] ^= 0xFF;
        fs::write(path, bytes).unwrap();
    }

    fn assert_bad_exclusion(path: &Path) {
        let result = verify(path).unwrap().unwrap();
        assert!(!result.intact);
        assert!(
            result.problems.iter().any(|p| p.contains("not exactly")),
            "{:?}",
            result.problems
        );
    }

    #[test]
    fn occurrences_are_found_across_chunk_boundaries() {
        let data = b"..abcd..abcd..";
        for chunk in 1..=data.len() {
            let found = find_occurrences(&mut &data[..], b"abcd", 2, chunk).unwrap();
            assert_eq!(found, [2, 8], "chunk size {chunk}");
        }
        let found = find_occurrences(&mut &data[..], b"abcd", 1, 4).unwrap();
        assert_eq!(found, [2]);
        assert!(
            find_occurrences(&mut &data[..], b"zz", 2, 4)
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            find_occurrences(&mut &b"aaaa"[..], b"aa", 3, 2).unwrap(),
            [0, 1, 2]
        );
        assert_eq!(find_occurrences(&mut &b"abc"[..], b"b", 2, 1).unwrap(), [1]);
    }

    #[test]
    fn archive_manifest_range_holds_the_manifest() {
        let (_dir, path, _) = signed_with(honest);
        let ranges = manifest_ranges(&path).unwrap().unwrap();
        let [range] = ranges.as_slice() else {
            panic!("expected one range: {ranges:?}");
        };
        let bytes = fs::read(&path).unwrap();
        let slice = &bytes[range.start as usize..range.end as usize];
        assert_eq!(
            slice,
            read_store(&path, archive::Kind::Tar.media_type()).unwrap()
        );
    }

    fn sample_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut central = Vec::new();
        for &(name, data) in entries {
            let name = name.as_bytes();
            let crc = archive::crc32(data);
            let len = data.len() as u32;
            let name_len = name.len() as u16;
            let offset = out.len() as u32;

            out.extend_from_slice(b"PK\x03\x04");
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&[0; 8]);
            out.extend_from_slice(&crc.to_le_bytes());
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(&name_len.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(name);
            out.extend_from_slice(data);

            central.extend_from_slice(b"PK\x01\x02");
            central.extend_from_slice(&20u16.to_le_bytes());
            central.extend_from_slice(&20u16.to_le_bytes());
            central.extend_from_slice(&[0; 8]);
            central.extend_from_slice(&crc.to_le_bytes());
            central.extend_from_slice(&len.to_le_bytes());
            central.extend_from_slice(&len.to_le_bytes());
            central.extend_from_slice(&name_len.to_le_bytes());
            central.extend_from_slice(&[0; 12]);
            central.extend_from_slice(&offset.to_le_bytes());
            central.extend_from_slice(name);
        }
        let cd_offset = out.len() as u32;
        let cd_len = central.len() as u32;
        let count = entries.len() as u16;
        out.extend_from_slice(&central);
        out.extend_from_slice(b"PK\x05\x06");
        out.extend_from_slice(&[0; 4]);
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&cd_len.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    fn sample_pdf() -> Vec<u8> {
        let mut stream = Vec::new();
        for i in 0..200 {
            writeln!(stream, "% document-payload-marker {i:04}").unwrap();
        }
        let mut obj4 = Vec::new();
        writeln!(obj4, "4 0 obj\n<< /Length {} >>\nstream", stream.len()).unwrap();
        obj4.extend_from_slice(&stream);
        obj4.extend_from_slice(b"\nendstream\nendobj\n");
        let objects: [&[u8]; 4] = [
            b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
            b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 /MediaBox [0 0 612 792] >>\nendobj\n",
            b"3 0 obj\n<< /Type /Page /Parent 2 0 R /Contents 4 0 R >>\nendobj\n",
            &obj4,
        ];
        let mut out = b"%PDF-1.4\n".to_vec();
        let mut offsets = Vec::with_capacity(objects.len());
        for obj in objects {
            offsets.push(out.len());
            out.extend_from_slice(obj);
        }
        let xref = out.len();
        let count = objects.len() + 1;
        writeln!(out, "xref\n0 {count}\n0000000000 65535 f ").unwrap();
        for offset in offsets {
            writeln!(out, "{offset:010} 00000 n ").unwrap();
        }
        writeln!(
            out,
            "trailer\n<< /Size {count} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF"
        )
        .unwrap();
        out
    }

    fn signed_file(name: &str, contents: &[u8]) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let keys = dir.path().join("keys");
        keys::generate(&keys, false).unwrap();
        let key = FileKey::load(&keys).unwrap();
        let path = dir.path().join(name);
        fs::write(&path, contents).unwrap();
        sign(&path, Arc::new(key)).unwrap();
        (dir, path)
    }

    #[test]
    fn archives_verify_and_unsign_exactly() {
        let mut gz = b"\x1F\x8B".to_vec();
        gz.extend_from_slice(&[7; 900]);
        let cases: [(&str, Vec<u8>); 2] = [("a.tar", vec![0; 2048]), ("a.tar.gz", gz)];
        for (name, original) in cases {
            let (_dir, path) = signed_file(name, &original);
            let result = verify(&path).unwrap().unwrap();
            assert!(result.intact, "{name}: {:?}", result.problems);
            let sidecar = sidecar_path(&path);
            assert!(unsign(&path, Some(&sidecar), false).unwrap());
            assert_eq!(fs::read(&path).unwrap(), original, "{name}");
            restore(&path, &sidecar).unwrap();
            assert!(verify(&path).unwrap().unwrap().intact, "{name}");
        }
    }

    #[test]
    fn zip_and_documents_sign_verify_and_unsign() {
        let content_types = br#"<?xml version="1.0" encoding="UTF-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
<Default Extension="xml" ContentType="application/xml"/>
</Types>"#;
        let payload = b"document-payload-marker ".repeat(80);
        let cases: [(&str, Vec<u8>, bool); 6] = [
            ("a.zip", sample_zip(&[("hello.txt", &payload)]), true),
            (
                "a.epub",
                sample_zip(&[
                    ("mimetype", b"application/epub+zip"),
                    ("OEBPS/content.xhtml", &payload),
                ]),
                true,
            ),
            (
                "a.docx",
                sample_zip(&[
                    ("[Content_Types].xml", content_types),
                    ("word/document.xml", &payload),
                ]),
                true,
            ),
            (
                "a.odt",
                sample_zip(&[
                    ("mimetype", b"application/vnd.oasis.opendocument.text"),
                    ("content.xml", &payload),
                ]),
                true,
            ),
            (
                "a.oxps",
                sample_zip(&[
                    ("[Content_Types].xml", content_types),
                    ("Documents/1/Pages/1.fpage", &payload),
                ]),
                true,
            ),
            ("a.pdf", sample_pdf(), false),
        ];

        for (name, original, expect_restore) in cases {
            let (_dir, path) = signed_file(name, &original);
            let result = verify(&path).unwrap().unwrap();
            assert!(result.intact, "{name}: {:?}", result.problems);

            let ranges = manifest_ranges(&path).unwrap().unwrap();
            let [range] = ranges.as_slice() else {
                panic!("{name}: expected one range, got {ranges:?}");
            };
            let signed_bytes = fs::read(&path).unwrap();
            let store = read_store(&path, media_type(&path).unwrap()).unwrap();
            assert_eq!(
                &signed_bytes[range.start as usize..range.end as usize],
                store.as_slice(),
                "{name}"
            );

            let tampered = path.with_file_name(format!("tampered-{name}"));
            let mut bad = signed_bytes.clone();
            let needle = b"document-payload-marker";
            let pos = bad
                .windows(needle.len())
                .position(|w| w == needle)
                .expect("payload marker present");
            bad[pos] ^= 0xFF;
            fs::write(&tampered, bad).unwrap();
            assert!(!verify(&tampered).unwrap().unwrap().intact, "{name}");

            let sidecar = sidecar_path(&path);
            assert!(unsign(&path, Some(&sidecar), false).unwrap(), "{name}");
            assert!(verify(&path).unwrap().is_none(), "{name}");
            if expect_restore {
                restore(&path, &sidecar).unwrap();
                assert!(verify(&path).unwrap().unwrap().intact, "{name}");
            }
        }
    }

    #[test]
    fn archive_change_outside_the_manifest_fails() {
        let mut gz = b"\x1F\x8B".to_vec();
        gz.extend_from_slice(&[7; 900]);
        let (_dir, path) = signed_file("a.tar.gz", &gz);
        flip(&path, 100);
        assert!(!verify(&path).unwrap().unwrap().intact);
    }

    /// A signed TAR, which needs no optional feature.
    fn signed_sample() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let keys = dir.path().join("keys");
        keys::generate(&keys, false).unwrap();
        let path = dir.path().join("sample.tar");
        let mut tar = vec![0x42; 1024];
        tar.extend_from_slice(&[0; 1024]);
        fs::write(&path, tar).unwrap();
        sign(&path, Arc::new(FileKey::load(&keys).unwrap())).unwrap();
        (dir, path, keys)
    }

    #[test]
    fn fingerprint_ignores_the_certificate_name() {
        let (_one, first, _) = signed_sample();
        let (_two, second, _) = signed_sample();
        let first = verify(&first).unwrap().unwrap();
        let second = verify(&second).unwrap().unwrap();
        assert_eq!(first.claimed_name, second.claimed_name);
        assert_ne!(first.fingerprint, second.fingerprint);
        assert!(first.fingerprint.is_some());
    }

    #[test]
    fn unknown_signer_is_intact_but_not_trusted() {
        let (_dir, path, _) = signed_sample();
        let result = verify(&path).unwrap().unwrap();
        assert!(result.intact && !result.trusted);
    }

    #[test]
    fn trusted_device_is_recognized_and_others_are_not() {
        let (_one, path, _) = signed_sample();
        let (_two, other, _) = signed_sample();
        let list = tempfile::tempdir().unwrap();
        let id = verify(&path).unwrap().unwrap().fingerprint.unwrap();
        assert_eq!(Trust::add(list.path(), &id).unwrap(), Added::Device);
        let trust = Trust::load(list.path()).unwrap();
        assert!(verify_with(&path, &trust).unwrap().unwrap().trusted);
        assert!(!verify_with(&other, &trust).unwrap().unwrap().trusted);
    }

    #[test]
    fn trusted_authority_covers_its_signers_only() {
        let (_one, path, keys) = signed_sample();
        let (_two, other, _) = signed_sample();
        let list = tempfile::tempdir().unwrap();
        let authority = keys.join("device-ca.pem");
        assert_eq!(
            Trust::add(list.path(), authority.to_str().unwrap()).unwrap(),
            Added::Authorities(1)
        );
        let trust = Trust::load(list.path()).unwrap();
        let result = verify_with(&path, &trust).unwrap().unwrap();
        assert!(result.intact && result.trusted, "{:?}", result.problems);
        assert!(!verify_with(&other, &trust).unwrap().unwrap().trusted);
    }

    #[test]
    fn camera_raw_is_read_only() {
        let dir = tempfile::tempdir().unwrap();
        let keys = dir.path().join("keys");
        keys::generate(&keys, false).unwrap();
        for name in ["a.arw", "a.NEF"] {
            let path = dir.path().join(name);
            fs::write(&path, b"not really raw").unwrap();
            let key = Arc::new(FileKey::load(&keys).unwrap());
            assert!(matches!(sign(&path, key), Err(Error::ReadOnlyFormat(_))));
            assert!(matches!(
                unsign(&path, None, false),
                Err(Error::ReadOnlyFormat(_))
            ));
            assert!(matches!(
                restore(&path, &keys),
                Err(Error::ReadOnlyFormat(_))
            ));
            assert!(is_supported(&path));
            assert!(!is_writable(&path));
        }
        assert!(is_supported(Path::new("photo.png")));
        assert!(is_writable(Path::new("photo.png")));
        assert!(is_supported(Path::new("bundle.tar.gz")));
        assert!(is_writable(Path::new("bundle.tar.gz")));
        for ext in [
            "pdf", "zip", "epub", "docx", "xlsx", "pptx", "docm", "xlsm", "pptm", "odt", "ods",
            "odp", "odg", "ott", "ots", "otp", "otg", "oxps",
        ] {
            let name = format!("doc.{ext}");
            assert!(is_supported(Path::new(&name)), "{name}");
            assert!(is_writable(Path::new(&name)), "{name}");
        }
        assert!(!is_supported(Path::new("video.mkv")));
        assert!(!is_writable(Path::new("video.mkv")));
        assert!(!is_supported(Path::new("notes.txt")));
        assert!(!is_writable(Path::new("notes.txt")));
    }

    #[test]
    fn tampered_file_is_never_trusted() {
        let (_dir, path, _) = signed_sample();
        let list = tempfile::tempdir().unwrap();
        let id = verify(&path).unwrap().unwrap().fingerprint.unwrap();
        Trust::add(list.path(), &id).unwrap();
        flip(&path, 100);
        let trust = Trust::load(list.path()).unwrap();
        let result = verify_with(&path, &trust).unwrap().unwrap();
        assert!(!result.intact && !result.trusted);
    }

    #[test]
    fn sign_preserves_mtime() {
        let dir = tempfile::tempdir().unwrap();
        let keys = dir.path().join("keys");
        keys::generate(&keys, false).unwrap();
        let path = dir.path().join("sample.tar");
        fs::write(&path, vec![0; 2048]).unwrap();
        let past =
            std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
        File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_modified(past)
            .unwrap();
        let before = fs::metadata(&path).unwrap().modified().unwrap();
        sign(&path, Arc::new(FileKey::load(&keys).unwrap())).unwrap();
        let after = fs::metadata(&path).unwrap().modified().unwrap();
        assert_eq!(after, before);
    }

    #[cfg(unix)]
    #[test]
    fn sign_updates_symlink_target_without_replacing_link() {
        let dir = tempfile::tempdir().unwrap();
        let keys = dir.path().join("keys");
        keys::generate(&keys, false).unwrap();
        let real = dir.path().join("real.tar");
        let link = dir.path().join("link.tar");
        fs::write(&real, vec![0; 2048]).unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();
        sign(&link, Arc::new(FileKey::load(&keys).unwrap())).unwrap();
        assert!(
            fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert!(verify(&real).unwrap().unwrap().intact);
    }

    #[test]
    fn sign_with_custom_options_embeds_metadata_and_omits_title() {
        let dir = tempfile::tempdir().unwrap();
        let keys = dir.path().join("keys");
        keys::generate_with_name(&keys, Some("Field Recorder"), false).unwrap();
        let path = dir.path().join("secret-draft.tar");
        fs::write(&path, vec![0; 2048]).unwrap();

        let options = SignOptions::new()
            .without_title()
            .with_digital_source_type(DIGITAL_SOURCE_CAPTURE)
            .with_claim_generator("camera-app", "2.1.0")
            .with_assertion("com.example.capture", json!({ "lens": "35mm" }))
            .with_reserve_size(20_480);
        sign_with(&path, Arc::new(FileKey::load(&keys).unwrap()), &options).unwrap();

        let result = verify(&path).unwrap().unwrap();
        assert!(result.intact, "{:?}", result.problems);
        assert_eq!(result.claimed_name.as_deref(), Some("Field Recorder"));
        let report: Value = serde_json::from_str(&result.report).unwrap();
        let label = report["active_manifest"].as_str().unwrap();
        let manifest = &report["manifests"][label];
        assert!(!result.report.contains("secret-draft.tar"));
        assert!(manifest.get("title").is_none_or(Value::is_null));
        assert_eq!(manifest["claim_generator_info"][0]["name"], "camera-app");
        assert!(result.report.contains(DIGITAL_SOURCE_CAPTURE));
        assert!(result.report.contains("com.example.capture"));
    }

    #[test]
    fn honest_archive_verifies_and_detects_change() {
        let (_dir, path, data) = signed_with(honest);
        assert!(verify(&path).unwrap().unwrap().intact);
        flip(&path, data);
        assert!(!verify(&path).unwrap().unwrap().intact);
    }

    #[test]
    fn exclusion_covering_all_media_is_rejected() {
        let (_dir, path, _) = signed_with(|range| vec![HashRange::new(0, range.end)]);
        assert_bad_exclusion(&path);
    }

    #[test]
    fn exclusion_starting_early_is_rejected() {
        let (_dir, path, _) = signed_with(|range| {
            vec![HashRange::new(
                range.start - 1024,
                range.end - range.start + 1024,
            )]
        });
        assert_bad_exclusion(&path);
    }

    #[test]
    fn extra_exclusion_range_is_rejected() {
        let (_dir, path, _) = signed_with(|range| {
            let mut ranges = vec![HashRange::new(40, 1024)];
            ranges.extend(honest(range));
            ranges
        });
        assert_bad_exclusion(&path);
    }

    #[test]
    fn manifest_location_other_than_frame_is_rejected() {
        let (_dir, path, _) =
            signed_with(|range| vec![HashRange::new(range.start + 1, range.end - range.start - 1)]);
        assert_bad_exclusion(&path);
    }
}
