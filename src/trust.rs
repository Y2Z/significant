//! Which signers to trust: individual devices, and certificate authorities.
use std::collections::BTreeSet;
use std::fs;
use std::io::Write as _;
use std::path::Path;

use sha2::{Digest, Sha256};

use crate::Error;

const DEVICES_FILE: &str = "trusted-devices.txt";
const AUTHORITIES_FILE: &str = "trusted-authorities.pem";
const LOCK: &str = ".trust.lock";
const FINGERPRINT_LEN: usize = 64;

/// The signers `verify` should treat as known. Empty by default.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Trust {
    devices: BTreeSet<String>,
    authorities: String,
}

/// What [`Trust::add`] stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Added {
    Device,
    Authorities(usize),
}

/// What [`Trust::remove`] removed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Removed {
    Device,
    Authorities(usize),
    NotFound,
}

impl Trust {
    /// Loads a trust list. Missing files mean nothing is trusted.
    pub fn load(dir: &Path) -> Result<Self, Error> {
        Ok(Self {
            devices: read_optional(&dir.join(DEVICES_FILE))?
                .lines()
                .filter_map(parse_fingerprint)
                .collect(),
            authorities: read_optional(&dir.join(AUTHORITIES_FILE))?,
        })
    }

    /// Saves a device fingerprint, or the authorities in a PEM file.
    pub fn add(dir: &Path, value: &str) -> Result<Added, Error> {
        fs::create_dir_all(dir)?;
        let _lock = lock_dir(dir)?;
        if let Some(fingerprint) = parse_fingerprint(value) {
            if !Self::load(dir)?.devices.contains(&fingerprint) {
                append(&dir.join(DEVICES_FILE), &format!("{fingerprint}\n"))?;
            }
            return Ok(Added::Device);
        }

        let incoming = read_pem_certs(value)?;
        let authorities_path = dir.join(AUTHORITIES_FILE);
        let existing_text = read_optional(&authorities_path)?;
        let mut seen: BTreeSet<Vec<u8>> = if existing_text.trim().is_empty() {
            BTreeSet::new()
        } else {
            certificates(existing_text.as_bytes())?
                .into_iter()
                .collect()
        };

        let mut bundle = String::new();
        let mut unique_input = BTreeSet::new();
        for der in incoming {
            unique_input.insert(der.clone());
            if seen.insert(der.clone()) {
                bundle.push_str(&encode_cert(der));
            }
        }
        if !bundle.is_empty() {
            append(&authorities_path, &bundle)?;
        }
        Ok(Added::Authorities(unique_input.len()))
    }

    /// Removes a trusted device fingerprint, an authority certificate matching
    /// a fingerprint, or every authority certificate found in a PEM file.
    pub fn remove(dir: &Path, value: &str) -> Result<Removed, Error> {
        if let Some(target) = parse_fingerprint(value) {
            if !dir.exists() {
                return Ok(Removed::NotFound);
            }
            let _lock = lock_dir(dir)?;
            let mut devices = Self::load(dir)?.devices;
            if devices.remove(&target) {
                let mut text = String::new();
                for id in &devices {
                    text.push_str(id);
                    text.push('\n');
                }
                write_atomic(dir, DEVICES_FILE, &text)?;
                return Ok(Removed::Device);
            }
            let authorities_path = dir.join(AUTHORITIES_FILE);
            let existing_text = read_optional(&authorities_path)?;
            if existing_text.trim().is_empty() {
                return Ok(Removed::NotFound);
            }
            let existing = certificates(existing_text.as_bytes())?;
            let before = existing.len();
            let kept: Vec<Vec<u8>> = existing
                .into_iter()
                .filter(|der| sha256_hex(der) != target)
                .collect();
            let removed = before - kept.len();
            if removed == 0 {
                return Ok(Removed::NotFound);
            }
            let bundle: String = kept.into_iter().map(encode_cert).collect();
            write_atomic(dir, AUTHORITIES_FILE, &bundle)?;
            return Ok(Removed::Authorities(removed));
        }

        let incoming = read_pem_certs(value)?;
        if !dir.exists() {
            return Ok(Removed::NotFound);
        }
        let _lock = lock_dir(dir)?;
        let authorities_path = dir.join(AUTHORITIES_FILE);
        let existing_text = read_optional(&authorities_path)?;
        if existing_text.trim().is_empty() {
            return Ok(Removed::NotFound);
        }
        let targets: BTreeSet<Vec<u8>> = incoming.into_iter().collect();
        let existing = certificates(existing_text.as_bytes())?;
        let before = existing.len();
        let kept: Vec<Vec<u8>> = existing
            .into_iter()
            .filter(|der| !targets.contains(der))
            .collect();
        let removed = before - kept.len();
        if removed == 0 {
            return Ok(Removed::NotFound);
        }
        let bundle: String = kept.into_iter().map(encode_cert).collect();
        write_atomic(dir, AUTHORITIES_FILE, &bundle)?;
        Ok(Removed::Authorities(removed))
    }

    pub fn has_device(&self, fingerprint: &str) -> bool {
        self.devices.contains(fingerprint)
    }

    /// Trusted device fingerprints, normalized to lowercase hex.
    pub fn devices(&self) -> &BTreeSet<String> {
        &self.devices
    }

    /// The authorities as a PEM bundle, if there are any.
    pub fn authorities(&self) -> Option<&str> {
        (!self.authorities.trim().is_empty()).then_some(&self.authorities)
    }

    /// SHA-256 fingerprints of every trusted authority certificate, in order.
    pub fn authority_fingerprints(&self) -> Result<Vec<String>, Error> {
        if self.authorities.trim().is_empty() {
            return Ok(Vec::new());
        }
        Ok(certificates(self.authorities.as_bytes())?
            .iter()
            .map(|der| sha256_hex(der))
            .collect())
    }
}

/// SHA-256 of the signing certificate, the first in a PEM chain.
///
/// Unlike a certificate's name, this cannot be copied: a certificate only
/// verifies a signature made by its own private key.
pub fn fingerprint(chain_pem: &[u8]) -> Result<String, Error> {
    let certificates = certificates(chain_pem)?;
    let leaf = certificates
        .first()
        .ok_or_else(|| Error::Trust("certificate chain is empty".to_owned()))?;
    Ok(sha256_hex(leaf))
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn lock_dir(dir: &Path) -> Result<fs::File, Error> {
    let lock = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(dir.join(LOCK))?;
    lock.lock()?;
    Ok(lock)
}

fn read_pem_certs(value: &str) -> Result<Vec<Vec<u8>>, Error> {
    let text = match fs::read_to_string(value) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(Error::Trust(format!(
                "{value} is not a fingerprint or a PEM file"
            )));
        }
        Err(error) => return Err(error.into()),
    };
    let incoming = certificates(text.as_bytes())?;
    if incoming.is_empty() {
        return Err(Error::Trust(format!("{value} has no certificates")));
    }
    Ok(incoming)
}

fn encode_cert(der: Vec<u8>) -> String {
    let encoded = pem::encode(&pem::Pem::new("CERTIFICATE", der)).replace("\r\n", "\n");
    ensure_newline(encoded)
}

fn write_atomic(dir: &Path, name: &str, text: &str) -> Result<(), Error> {
    let target = dir.join(name);
    let mut temp = tempfile::NamedTempFile::new_in(dir)?;
    temp.write_all(text.as_bytes())?;
    temp.as_file().sync_all()?;
    if let Ok(meta) = fs::metadata(&target) {
        let _ = fs::set_permissions(temp.path(), meta.permissions());
    }
    temp.persist(&target).map_err(|e| Error::Io(e.error))?;
    Ok(())
}

fn certificates(pem_text: &[u8]) -> Result<Vec<Vec<u8>>, Error> {
    let blocks = pem::parse_many(pem_text).map_err(|e| Error::Trust(e.to_string()))?;
    Ok(blocks
        .iter()
        .filter(|block| block.tag() == "CERTIFICATE")
        .map(|block| block.contents().to_vec())
        .collect())
}

/// Accepts 64 hex digits, with or without a `sha256:` prefix.
fn parse_fingerprint(value: &str) -> Option<String> {
    let value = value.trim();
    let value = value.strip_prefix("sha256:").unwrap_or(value);
    (value.len() == FINGERPRINT_LEN && value.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .then(|| value.to_ascii_lowercase())
}

fn read_optional(path: &Path) -> Result<String, Error> {
    match fs::read_to_string(path) {
        Ok(text) => Ok(text),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        Err(error) => Err(error.into()),
    }
}

fn append(path: &Path, text: &str) -> Result<(), Error> {
    let mut file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?;
    file.write_all(text.as_bytes())?;
    file.sync_all()?;
    Ok(())
}

fn ensure_newline(mut text: String) -> String {
    if !text.ends_with('\n') {
        text.push('\n');
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprints_are_normalized() {
        let hex = "AB".repeat(32);
        let expected = "ab".repeat(32);
        assert_eq!(parse_fingerprint(&hex).as_deref(), Some(expected.as_str()));
        let prefixed = format!(" sha256:{hex}\n");
        assert_eq!(
            parse_fingerprint(&prefixed).as_deref(),
            Some(expected.as_str())
        );
        assert!(parse_fingerprint("abcd").is_none());
        assert!(parse_fingerprint(&"zz".repeat(32)).is_none());
    }

    #[test]
    fn devices_are_saved_once() {
        let dir = tempfile::tempdir().unwrap();
        let value = "cd".repeat(32);
        assert_eq!(Trust::add(dir.path(), &value).unwrap(), Added::Device);
        assert_eq!(Trust::add(dir.path(), &value).unwrap(), Added::Device);
        let text = fs::read_to_string(dir.path().join(DEVICES_FILE)).unwrap();
        assert_eq!(text.lines().count(), 1);
        assert!(Trust::load(dir.path()).unwrap().has_device(&value));
    }

    #[test]
    fn missing_lists_trust_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let trust = Trust::load(dir.path()).unwrap();
        assert_eq!(trust, Trust::default());
        assert!(trust.authorities().is_none());
    }

    #[test]
    fn bad_values_are_rejected() {
        let dir = tempfile::tempdir().unwrap();
        assert!(Trust::add(dir.path(), "not-a-file").is_err());
        let empty = dir.path().join("empty.pem");
        fs::write(&empty, "no certificates here").unwrap();
        assert!(Trust::add(dir.path(), empty.to_str().unwrap()).is_err());
    }

    #[test]
    fn authorities_are_sanitized_and_deduplicated() {
        let dir = tempfile::tempdir().unwrap();
        let cert = pem::encode(&pem::Pem::new("CERTIFICATE", vec![1, 2, 3, 4]));
        let key = pem::encode(&pem::Pem::new("PRIVATE KEY", vec![9, 9, 9]));
        let input = dir.path().join("ca.pem");
        fs::write(
            &input,
            format!("# comment with ''' toml quotes\n{cert}\n{key}\n{cert}"),
        )
        .unwrap();

        let path = input.to_str().unwrap();
        assert_eq!(Trust::add(dir.path(), path).unwrap(), Added::Authorities(1));
        assert_eq!(Trust::add(dir.path(), path).unwrap(), Added::Authorities(1));

        let saved = fs::read_to_string(dir.path().join(AUTHORITIES_FILE)).unwrap();
        assert!(!saved.contains("'''"));
        assert!(!saved.contains("PRIVATE KEY"));
        assert_eq!(certificates(saved.as_bytes()).unwrap().len(), 1);
    }

    #[test]
    fn devices_and_authorities_can_be_listed_and_removed() {
        let dir = tempfile::tempdir().unwrap();
        let dev = "ef".repeat(32);
        let ca1 = vec![1, 2, 3, 4];
        let ca2 = vec![5, 6, 7, 8];
        let pem1 = dir.path().join("ca1.pem");
        let pem2 = dir.path().join("ca2.pem");
        fs::write(&pem1, encode_cert(ca1.clone())).unwrap();
        fs::write(&pem2, encode_cert(ca2.clone())).unwrap();

        Trust::add(dir.path(), &dev).unwrap();
        Trust::add(dir.path(), pem1.to_str().unwrap()).unwrap();
        Trust::add(dir.path(), pem2.to_str().unwrap()).unwrap();

        let trust = Trust::load(dir.path()).unwrap();
        assert_eq!(trust.devices().len(), 1);
        assert!(trust.devices().contains(&dev));
        let auth_ids = trust.authority_fingerprints().unwrap();
        assert_eq!(auth_ids, vec![sha256_hex(&ca1), sha256_hex(&ca2)]);

        // Remove device by fingerprint
        assert_eq!(
            Trust::remove(dir.path(), &format!("sha256:{dev}")).unwrap(),
            Removed::Device
        );
        assert_eq!(Trust::remove(dir.path(), &dev).unwrap(), Removed::NotFound);

        // Remove first authority by fingerprint, second by PEM file
        assert_eq!(
            Trust::remove(dir.path(), &sha256_hex(&ca1)).unwrap(),
            Removed::Authorities(1)
        );
        assert_eq!(
            Trust::remove(dir.path(), pem2.to_str().unwrap()).unwrap(),
            Removed::Authorities(1)
        );
        assert_eq!(
            Trust::remove(dir.path(), pem2.to_str().unwrap()).unwrap(),
            Removed::NotFound
        );

        let empty = Trust::load(dir.path()).unwrap();
        assert!(empty.devices().is_empty());
        assert!(empty.authority_fingerprints().unwrap().is_empty());
        assert!(empty.authorities().is_none());
    }
}
