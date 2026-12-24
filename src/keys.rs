//! Signing keys. `DeviceKey` is the seam for phone hardware.
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use p256::ecdsa::signature::Signer as _;
use p256::ecdsa::{Signature, SigningKey};
use p256::pkcs8::DecodePrivateKey as _;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyIdMethod, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256,
};
use time::{Duration, OffsetDateTime};

use crate::Error;

const LEAF_KEY: &str = "signing-key.pem";
const CHAIN: &str = "chain.pem";
const AUTHORITY: &str = "device-ca.pem";
const LOCK: &str = ".key.lock";
const VALIDITY_DAYS: i64 = 3650;

/// A P-256 key that can sign but need not reveal its private half.
///
/// A phone implementation would call Android Keystore or the iOS Secure
/// Enclave here. `sign_es256` must return the 64-byte `r || s` form, not DER;
/// use [`der_to_es256_raw`] if the hardware API returns ASN.1 DER.
pub trait DeviceKey: Send + Sync {
    fn certificate_chain_pem(&self) -> &[u8];
    fn sign_es256(&self, message: &[u8]) -> Result<[u8; 64], Error>;
}

/// Converts an ASN.1 DER-encoded ECDSA P-256 signature (as returned by
/// Android Keystore and the iOS Secure Enclave) into the 64-byte `r || s`
/// form expected by [`DeviceKey::sign_es256`].
pub fn der_to_es256_raw(der: &[u8]) -> Result<[u8; 64], Error> {
    let signature = Signature::from_der(der).map_err(key_error)?;
    Ok(signature.to_bytes().into())
}

/// Development key stored in a file. It does not meet the hardware goal.
pub struct FileKey {
    key: SigningKey,
    chain: Vec<u8>,
}

impl FileKey {
    pub fn load(dir: &Path) -> Result<Self, Error> {
        let pem = fs::read_to_string(dir.join(LEAF_KEY)).map_err(|source| Error::KeyMissing {
            dir: dir.to_path_buf(),
            source,
        })?;
        let key = SigningKey::from_pkcs8_pem(&pem).map_err(|e| Error::Key(e.to_string()))?;
        let chain = fs::read(dir.join(CHAIN))?;
        Ok(Self { key, chain })
    }

    /// Loads the key in `dir`, creating one if there is none. Also returns the
    /// new fingerprint when a key was created.
    ///
    /// Processes starting at the same time all end up with the same key. The
    /// lock is released by the operating system, even after a crash.
    pub fn load_or_create(dir: &Path) -> Result<(Self, Option<String>), Error> {
        let _lock = lock_dir(dir)?;
        if dir.join(LEAF_KEY).exists() {
            return Ok((Self::load(dir)?, None));
        }
        let fingerprint = generate_locked(dir, None, false)?;
        Ok((Self::load(dir)?, Some(fingerprint)))
    }

    /// SHA-256 fingerprint of this key's leaf certificate.
    pub fn fingerprint(&self) -> Result<String, Error> {
        crate::trust::fingerprint(&self.chain)
    }
}

impl DeviceKey for FileKey {
    fn certificate_chain_pem(&self) -> &[u8] {
        &self.chain
    }

    fn sign_es256(&self, message: &[u8]) -> Result<[u8; 64], Error> {
        let signature: Signature = self.key.sign(message);
        Ok(signature.to_bytes().into())
    }
}

/// The default key directory: `$SIGNIFICANT_HOME`, or else
/// `$XDG_CONFIG_HOME/significant` or `~/.config/significant` on Linux and macOS,
/// and `%APPDATA%\significant` on Windows.
pub fn default_key_dir() -> Result<PathBuf, Error> {
    crate::paths::key_dir(|name| std::env::var_os(name), cfg!(windows))
        .ok_or_else(|| Error::Key("cannot find a home directory; set SIGNIFICANT_HOME".into()))
}

/// Returns the SHA-256 fingerprint of the signing key in `dir`, without
/// reading the private key or creating one.
pub fn fingerprint(dir: &Path) -> Result<String, Error> {
    let chain = fs::read(dir.join(CHAIN)).map_err(|source| Error::KeyMissing {
        dir: dir.to_path_buf(),
        source,
    })?;
    crate::trust::fingerprint(&chain)
}

/// Returns the device CA certificate PEM in `dir`, for sharing with verifiers.
pub fn authority_pem(dir: &Path) -> Result<String, Error> {
    fs::read_to_string(dir.join(AUTHORITY)).map_err(|source| Error::KeyMissing {
        dir: dir.to_path_buf(),
        source,
    })
}

/// Creates a device CA and a leaf certificate. Returns the device fingerprint.
pub fn generate(dir: &Path, force: bool) -> Result<String, Error> {
    generate_with_name(dir, None, force)
}

/// Like [`generate`], with an optional Common Name for the leaf certificate.
pub fn generate_with_name(dir: &Path, name: Option<&str>, force: bool) -> Result<String, Error> {
    let _lock = lock_dir(dir)?;
    generate_locked(dir, name, force)
}

fn lock_dir(dir: &Path) -> Result<fs::File, Error> {
    fs::create_dir_all(dir)?;
    let lock = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(dir.join(LOCK))?;
    lock.lock()?;
    Ok(lock)
}

fn generate_locked(dir: &Path, name: Option<&str>, force: bool) -> Result<String, Error> {
    if dir.join(LEAF_KEY).exists() && !force {
        return Err(Error::KeyExists(dir.to_path_buf()));
    }
    let leaf_name = match name {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err(Error::Key("certificate name cannot be empty".to_owned()));
            }
            trimmed
        }
        None => "significant device",
    };

    let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(key_error)?;
    let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(key_error)?;

    let mut ca = params("significant device CA")?;
    ca.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    ca.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let ca_cert = ca.self_signed(&ca_key).map_err(key_error)?;

    let mut leaf = params(leaf_name)?;
    leaf.is_ca = IsCa::ExplicitNoCa;
    leaf.use_authority_key_identifier_extension = true;
    leaf.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    leaf.extended_key_usages = vec![ExtendedKeyUsagePurpose::EmailProtection];
    let leaf_cert = leaf
        .signed_by(&leaf_key, &ca_cert, &ca_key)
        .map_err(key_error)?;

    // The key is written last, so its presence means the set is complete.
    let chain = format!("{}{}", leaf_cert.pem(), ca_cert.pem());
    write_atomic(dir, CHAIN, chain.as_bytes(), false)?;
    write_atomic(dir, AUTHORITY, ca_cert.pem().as_bytes(), false)?;
    write_atomic(dir, LEAF_KEY, leaf_key.serialize_pem().as_bytes(), true)?;
    crate::trust::fingerprint(chain.as_bytes())
}

fn params(name: &str) -> Result<CertificateParams, Error> {
    let mut params = CertificateParams::new(Vec::<String>::new()).map_err(key_error)?;
    let mut subject = DistinguishedName::new();
    subject.push(DnType::CommonName, name);
    subject.push(DnType::OrganizationName, "significant self-issued device");
    params.distinguished_name = subject;
    params.key_identifier_method = KeyIdMethod::Sha256;
    let now = OffsetDateTime::now_utc();
    params.not_before = now - Duration::days(1);
    params.not_after = now + Duration::days(VALIDITY_DAYS);
    Ok(params)
}

fn key_error(error: impl std::fmt::Display) -> Error {
    Error::Key(error.to_string())
}

fn write_atomic(dir: &Path, name: &str, bytes: &[u8], private: bool) -> Result<(), Error> {
    let mut temp = tempfile::NamedTempFile::new_in(dir)?;
    temp.write_all(bytes)?;
    temp.as_file().sync_all()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = if private { 0o600 } else { 0o644 };
        fs::set_permissions(temp.path(), fs::Permissions::from_mode(mode))?;
    }
    #[cfg(not(unix))]
    let _ = private;
    temp.persist(dir.join(name))
        .map_err(|e| Error::Io(e.error))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_use_creates_a_key_and_later_uses_load_it() {
        let dir = tempfile::tempdir().unwrap();
        let keys = dir.path().join("nested/keys");
        let (first, created) = FileKey::load_or_create(&keys).unwrap();
        assert!(created.is_some());
        let (second, created) = FileKey::load_or_create(&keys).unwrap();
        assert!(created.is_none());
        assert_eq!(
            first.certificate_chain_pem(),
            second.certificate_chain_pem()
        );
    }

    #[test]
    fn parallel_first_uses_share_one_key() {
        let dir = tempfile::tempdir().unwrap();
        let threads: Vec<_> = (0..8)
            .map(|_| {
                let keys = dir.path().join("keys");
                std::thread::spawn(move || FileKey::load_or_create(&keys).unwrap())
            })
            .collect();
        let results: Vec<_> = threads.into_iter().map(|t| t.join().unwrap()).collect();
        let created = results.iter().filter(|(_, new)| new.is_some()).count();
        assert_eq!(created, 1);
        let chain = results[0].0.certificate_chain_pem();
        assert!(
            results
                .iter()
                .all(|(key, _)| key.certificate_chain_pem() == chain)
        );
    }

    #[cfg(unix)]
    #[test]
    fn force_regenerate_tightens_private_key_permissions() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let keys = dir.path().join("keys");
        generate(&keys, false).unwrap();
        let key_path = keys.join(LEAF_KEY);
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).unwrap();
        generate(&keys, true).unwrap();
        let mode = fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[test]
    fn der_signature_converts_to_raw_es256() {
        let dir = tempfile::tempdir().unwrap();
        let (key, _) = FileKey::load_or_create(dir.path()).unwrap();
        let sig: Signature = key.key.sign(b"test payload");
        let der = sig.to_der();
        let raw = der_to_es256_raw(der.as_ref()).unwrap();
        assert_eq!(raw, <[u8; 64]>::from(sig.to_bytes()));
        assert!(der_to_es256_raw(b"not der").is_err());
    }

    #[test]
    fn key_inspection_and_custom_name_work() {
        let dir = tempfile::tempdir().unwrap();
        assert!(matches!(
            fingerprint(dir.path()),
            Err(Error::KeyMissing { .. })
        ));
        assert!(matches!(
            authority_pem(dir.path()),
            Err(Error::KeyMissing { .. })
        ));
        assert!(generate_with_name(dir.path(), Some("   "), false).is_err());

        let id = generate_with_name(dir.path(), Some("Studio Camera"), false).unwrap();
        assert_eq!(fingerprint(dir.path()).unwrap(), id);
        let loaded = FileKey::load(dir.path()).unwrap();
        assert_eq!(loaded.fingerprint().unwrap(), id);
        assert!(
            authority_pem(dir.path())
                .unwrap()
                .contains("BEGIN CERTIFICATE")
        );
    }
}
