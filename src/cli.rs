use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use anyhow::Result;
use clap::{Parser, Subcommand};
use significant::{Added, DeviceKey, FileKey, Removed, SignOptions, Trust, keys};

#[derive(Parser)]
#[command(version, about = "Sign and verify media files with no sidecar files")]
struct Cli {
    /// Key directory. Defaults to $SIGNIFICANT_HOME, or a per-user folder.
    #[arg(long, global = true)]
    key_dir: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create a signing key. `sign` does this for you on first use
    Keygen {
        /// Common Name for the device certificate
        #[arg(long)]
        name: Option<String>,
        /// Replace an existing key
        #[arg(long)]
        force: bool,
    },
    /// Show this device's signing identity
    Id {
        /// Print the device CA certificate PEM for sharing with `significant trust`
        #[arg(long)]
        export_ca: bool,
    },
    /// Embed a signature in one or more files
    Sign {
        #[arg(required = true)]
        files: Vec<PathBuf>,
        /// RFC 3161 Time Stamp Authority URL
        #[arg(long)]
        tsa_url: Option<String>,
        /// Manifest title (defaults to the file name)
        #[arg(long, conflicts_with = "no_title")]
        title: Option<String>,
        /// Do not embed the file name as the manifest title
        #[arg(long)]
        no_title: bool,
    },
    /// Check embedded signatures on one or more files
    Verify {
        #[arg(required = true)]
        files: Vec<PathBuf>,
        /// Print the full report as JSON
        #[arg(long)]
        json: bool,
        /// Fail unless the signer is trusted
        #[arg(long)]
        require_trust: bool,
    },
    /// Trust a device fingerprint or PEM authorities, or list trusted signers
    Trust {
        /// Device fingerprint or PEM file. Omit to list trusted signers.
        signer: Option<String>,
    },
    /// Remove a device fingerprint or PEM authorities from the trust list
    Untrust { signer: String },
    /// Print the byte ranges the manifest occupies, as "start length"
    Ranges {
        #[arg(required = true)]
        files: Vec<PathBuf>,
    },
    /// Remove an embedded signature, saving its manifest next to the file
    Unsign {
        #[arg(required = true)]
        files: Vec<PathBuf>,
        /// Delete the manifest instead of saving it
        #[arg(long, conflicts_with = "force")]
        discard: bool,
        /// Replace an existing saved manifest
        #[arg(long)]
        force: bool,
    },
    /// Put a saved manifest back
    Restore {
        file: PathBuf,
        /// Manifest file. Defaults to FILE.c2pa.
        manifest: Option<PathBuf>,
    },
}

pub fn run() -> ExitCode {
    match execute() {
        Ok(code) => code,
        Err(error) => {
            eprintln!("error: {error:#}");
            ExitCode::from(2)
        }
    }
}

fn execute() -> Result<ExitCode> {
    let cli = Cli::parse();
    let key_dir = || cli.key_dir.clone().map_or_else(keys::default_key_dir, Ok);
    match &cli.command {
        Command::Keygen { name, force } => {
            let dir = key_dir()?;
            let id = keys::generate_with_name(&dir, name.as_deref(), *force)?;
            println!("fingerprint sha256:{id}");
            println!("keys in {}", dir.display());
        }
        Command::Id { export_ca } => {
            let dir = key_dir()?;
            if *export_ca {
                print!("{}", keys::authority_pem(&dir)?);
            } else {
                let id = keys::fingerprint(&dir)?;
                println!("fingerprint sha256:{id}");
                println!("keys in {}", dir.display());
            }
        }
        Command::Sign {
            files,
            tsa_url,
            title,
            no_title,
        } => {
            let dir = key_dir()?;
            let (key, created) = FileKey::load_or_create(&dir)?;
            if let Some(id) = created {
                eprintln!("created signing key: sha256:{id}");
                eprintln!(
                    "stored in {}; back it up to keep this identity",
                    dir.display()
                );
            }
            let mut options = SignOptions::new();
            if *no_title {
                options = options.without_title();
            } else if let Some(title) = title {
                options = options.with_title(title.as_str());
            }
            if let Some(url) = tsa_url {
                options = options.with_tsa_url(url.as_str());
            }
            let key: Arc<dyn DeviceKey> = Arc::new(key);
            if let [file] = files.as_slice() {
                significant::sign_with(file, key, &options)?;
                println!("signed {}", file.display());
            } else {
                let mut failed = false;
                for file in files {
                    match significant::sign_with(file, Arc::clone(&key), &options) {
                        Ok(()) => println!("signed {}", file.display()),
                        Err(error) => {
                            eprintln!("error: {}: {error}", file.display());
                            failed = true;
                        }
                    }
                }
                if failed {
                    return Ok(ExitCode::from(2));
                }
            }
        }
        Command::Verify {
            files,
            json,
            require_trust,
        } => {
            let trust = match key_dir() {
                Ok(dir) => Trust::load(&dir)?,
                Err(_) => Trust::default(),
            };
            return if let [file] = files.as_slice() {
                verify_single(file, &trust, *json, *require_trust)
            } else {
                verify_batch(files, &trust, *json, *require_trust)
            };
        }
        Command::Trust { signer } => match signer {
            Some(signer) => match Trust::add(&key_dir()?, signer)? {
                Added::Device => println!("trusted device {signer}"),
                Added::Authorities(count) => println!("trusted {count} authority certificate(s)"),
            },
            None => {
                let trust = Trust::load(&key_dir()?)?;
                let authorities = trust.authority_fingerprints()?;
                if trust.devices().is_empty() && authorities.is_empty() {
                    println!("no trusted signers");
                } else {
                    for id in trust.devices() {
                        println!("device sha256:{id}");
                    }
                    for id in authorities {
                        println!("authority sha256:{id}");
                    }
                }
            }
        },
        Command::Untrust { signer } => match Trust::remove(&key_dir()?, signer)? {
            Removed::Device => println!("removed trusted device {signer}"),
            Removed::Authorities(count) => println!("removed {count} authority certificate(s)"),
            Removed::NotFound => {
                println!("{signer} is not in the trust list");
                return Ok(ExitCode::from(1));
            }
        },
        Command::Ranges { files } => {
            if let [file] = files.as_slice() {
                let Some(ranges) = significant::manifest_ranges(file)? else {
                    println!("unsigned");
                    return Ok(ExitCode::from(1));
                };
                for range in ranges {
                    println!("{} {}", range.start, range.end - range.start);
                }
            } else {
                let mut had_error = false;
                let mut had_unsigned = false;
                for (index, file) in files.iter().enumerate() {
                    if index > 0 {
                        println!();
                    }
                    println!("==> {}", file.display());
                    match significant::manifest_ranges(file) {
                        Ok(Some(ranges)) => {
                            for range in ranges {
                                println!("{} {}", range.start, range.end - range.start);
                            }
                        }
                        Ok(None) => {
                            println!("unsigned");
                            had_unsigned = true;
                        }
                        Err(error) => {
                            eprintln!("error: {}: {error}", file.display());
                            had_error = true;
                        }
                    }
                }
                if had_error {
                    return Ok(ExitCode::from(2));
                }
                if had_unsigned {
                    return Ok(ExitCode::from(1));
                }
            }
        }
        Command::Unsign {
            files,
            discard,
            force,
        } => {
            if let [file] = files.as_slice() {
                unsign_one(file, *discard, *force)?;
            } else {
                let mut failed = false;
                for file in files {
                    if let Err(error) = unsign_one(file, *discard, *force) {
                        eprintln!("error: {}: {error}", file.display());
                        failed = true;
                    }
                }
                if failed {
                    return Ok(ExitCode::from(2));
                }
            }
        }
        Command::Restore { file, manifest } => {
            let manifest = manifest
                .clone()
                .unwrap_or_else(|| significant::sidecar_path(file));
            significant::restore(file, &manifest)?;
            println!("restored {}", file.display());
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn unsign_one(file: &Path, discard: bool, force: bool) -> Result<()> {
    let sidecar = (!discard).then(|| significant::sidecar_path(file));
    if significant::unsign(file, sidecar.as_deref(), force)? {
        println!("unsigned {}", file.display());
        if let Some(sidecar) = sidecar {
            println!("manifest saved to {}", sidecar.display());
        }
    } else {
        println!("{} has no signature", file.display());
    }
    Ok(())
}

fn verify_single(file: &Path, trust: &Trust, json: bool, require_trust: bool) -> Result<ExitCode> {
    let Some(result) = significant::verify_with(file, trust)? else {
        if json {
            println!("{}", serde_json::json!({ "status": "unsigned" }));
        } else {
            println!("unsigned");
        }
        return Ok(ExitCode::from(1));
    };
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&verification_json(&result)?)?
        );
    } else {
        print_verification(&result);
    }
    if !result.intact || (require_trust && !result.trusted) {
        return Ok(ExitCode::from(1));
    }
    Ok(ExitCode::SUCCESS)
}

fn verify_batch(
    files: &[PathBuf],
    trust: &Trust,
    json: bool,
    require_trust: bool,
) -> Result<ExitCode> {
    let mut had_error = false;
    let mut had_failure = false;
    let mut reports = Vec::with_capacity(files.len());

    for (index, file) in files.iter().enumerate() {
        if !json {
            if index > 0 {
                println!();
            }
            println!("==> {}", file.display());
        }
        match significant::verify_with(file, trust) {
            Ok(Some(result)) => {
                if !result.intact || (require_trust && !result.trusted) {
                    had_failure = true;
                }
                if json {
                    let mut entry = verification_json(&result)?;
                    if let Some(map) = entry.as_object_mut() {
                        map.insert(
                            "file".to_owned(),
                            serde_json::Value::String(file.display().to_string()),
                        );
                    }
                    reports.push(entry);
                } else {
                    print_verification(&result);
                }
            }
            Ok(None) => {
                had_failure = true;
                if json {
                    reports.push(serde_json::json!({
                        "file": file.display().to_string(),
                        "status": "unsigned",
                    }));
                } else {
                    println!("unsigned");
                }
            }
            Err(error) => {
                had_error = true;
                if json {
                    reports.push(serde_json::json!({
                        "file": file.display().to_string(),
                        "status": "error",
                        "error": error.to_string(),
                    }));
                } else {
                    eprintln!("error: {}: {error}", file.display());
                }
            }
        }
    }

    if json {
        println!("{}", serde_json::to_string_pretty(&reports)?);
    }
    if had_error {
        return Ok(ExitCode::from(2));
    }
    if had_failure {
        return Ok(ExitCode::from(1));
    }
    Ok(ExitCode::SUCCESS)
}

fn verification_json(result: &significant::Verification) -> Result<serde_json::Value> {
    let c2pa: serde_json::Value = serde_json::from_str(&result.report)?;
    Ok(serde_json::json!({
        "status": if result.intact { "intact" } else { "failed" },
        "intact": result.intact,
        "trusted": result.trusted,
        "fingerprint": result.fingerprint.as_ref().map(|id| format!("sha256:{id}")),
        "claimed_name": if result.trusted {
            result.claimed_name.as_deref()
        } else {
            None
        },
        "timestamp": result.timestamp,
        "problems": result.problems,
        "c2pa": c2pa,
    }))
}

fn print_verification(result: &significant::Verification) {
    let content = if result.intact { "intact" } else { "FAILED" };
    println!("content: {content}");
    match &result.fingerprint {
        Some(id) => println!("signer: sha256:{id}"),
        None => println!("signer: unknown"),
    }
    if result.trusted
        && let Some(name) = &result.claimed_name
    {
        println!("name: {name}");
    }
    if let Some(time) = &result.timestamp {
        println!("signed: {time}");
    }
    let identity = match (result.intact, result.trusted) {
        (false, _) => "not checked, content failed",
        (true, true) => "trusted",
        (true, false) => "unknown",
    };
    println!("identity: {identity}");
    for problem in &result.problems {
        println!("problem: {problem}");
    }
}
