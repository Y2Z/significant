# significant

Sign if I can't. Sign and verify media files in place, with no sidecar files.

    significant sign video.mp4
    significant verify video.mp4
    significant unsign video.mp4
    significant restore video.mp4

`sign`, `verify`, `unsign` and `ranges` accept multiple files in one command.
`sign` also supports `--tsa-url <URL>` for RFC 3161 timestamps, `--title <TEXT>`,
and `--no-title` to omit the filename from the manifest. `verify --json` prints
machine-readable JSON.

`unsign` saves the manifest as `video.mp4.c2pa`. `restore` puts it back if it
still matches the file. The saved manifest identifies the signing device, so
use `unsign --discard` when removing a signature for privacy.

`significant` is a simple wrapper around [C2PA](https://c2pa.org). These formats use
C2PA's standard embedding through the `c2pa` crate:

- Images: PNG, JPEG, HEIC, HEIF, AVIF, WebP, GIF, TIFF, DNG, JPEG XL, SVG
- Video: MP4, M4V, MOV, AVI
- Audio: MP3, M4A, WAV, FLAC

Sony ARW and Nikon NEF files can only be verified. `c2pa` does not write them, so
`sign`, `unsign` and `restore` refuse them. Verification of these files is untested.

`scripts/smoke.sh` tests each format it can generate and reports any it skips.

MKV has no C2PA mapping, so `significant` stores the manifest store as a
Matroska attachment named `significant.c2pa`. Other C2PA tools will not find it.
This is the `mkv` feature, on by default. To build the CLI without it:

    cargo install significant --no-default-features --features cli

## Install

Download a binary for Linux, macOS or Windows from the
[releases page](https://github.com/Y2Z/significant/releases), or use Cargo:

    cargo install significant                  # CLI (default: cli + mkv)
    cargo install significant --features gui   # hybrid CLI + GUI

Release binaries include both the CLI and the GUI: running `significant` with no
arguments opens the graphical interface (when a display is available), while
passing arguments runs the CLI. The GUI verifies dropped files and folders without
modifying them, and can sign, unsign, restore, and manage keys and trust. Building
`--features gui` from source on Linux requires X11/Wayland, OpenGL, and GTK 3
development packages (`pkg-config`, `libxkbcommon-dev`, `libwayland-dev`,
`libx11-dev`, `libxcb1-dev`, `libgl1-mesa-dev`, `libegl1-mesa-dev`, `libgtk-3-dev`
on Debian/Ubuntu). To use `significant` as a Rust library only, disable default
features (`default-features = false`).

On Linux and macOS, make a downloaded binary executable with `chmod +x`. The macOS and
Windows binaries are not code-signed, so those systems may warn about them. Each release
includes `THIRD-PARTY-LICENSES.txt`, listing the licenses of the software in the binaries.

## Key location

Keys and the trust list live in one folder, which is worth backing up:

- Linux and macOS: `$XDG_CONFIG_HOME/significant`, or `~/.config/significant`
- Windows: `%APPDATA%\significant`

Set `SIGNIFICANT_HOME` to use another folder, or pass `--key-dir` for one command.

## Trust

`verify` always shows the signer's fingerprint. Another key cannot reuse it, but it
only tells you who signed if you know whose it is:

    significant id                           # show this device's fingerprint
    significant id --export-ca > my-ca.pem   # export this device's CA cert
    significant trust sha256:9f3a...         # trust one device
    significant trust newsroom-ca.pem        # trust a certificate authority
    significant trust                        # list trusted devices and authorities
    significant untrust sha256:9f3a...       # remove a device or authority
    significant verify video.mp4             # identity: trusted
    significant verify --require-trust video.mp4   # fails unless trusted

`sign` prints a device's fingerprint when it creates the key, `id` prints it
later, and `verify` shows the signer's fingerprint. Use `keygen --name "..."`
to set a certificate Common Name. A PEM file can also be a published list of
trusted authorities. The list lives in the key directory.

Trust is about who signed. Whether the content is intact is checked separately.

## Archives

`significant` also signs ZIP, TAR, `.tar.gz`, `.tgz`, `.tar.xz`, `.txz`, `.tar.zst`
and `.tzst` files. Nothing is unpacked or recompressed.

ZIP stores the manifest as a `META-INF/content_credential.c2pa` entry, the location
C2PA defines, so it extracts as a normal file. It does not yet use C2PA's collection
hash for ZIP, so other C2PA tools may not validate it.

TAR flavors append a small frame after the archive, and `tar` stops before it. This
format is specific to `significant`. Decompressing a `.tar.gz` or `.tar.xz` on its own
keeps the manifest bytes after the end of the TAR data.

Changing, re-zipping or recompressing an archive breaks the signature, even if the
files inside are identical. `.tar.bz2` is not supported yet.

## Manifest location

`significant ranges video.mp4` prints each manifest range as `start length`, and
`significant::manifest_ranges()` returns them in Rust. Hashers can skip those
bytes to get a value that ignores the manifest.

That value is not the hash of the original file, because container bytes around
the manifest (including ZIP CRCs and archive framing) remain. The ranges are
also read from the file, so verify it before relying on them. C2PA itself may
exclude more bytes than these, and MP4 uses its own hashing scheme, so other
validators should follow the signed manifest.

## Status

Early prototype.

- `sign` creates a key **file** on first use. Losing it means a new identity, so back
  it up. Use `keygen --force` to replace it. This is a development stand-in. The private key
  is not protected the way phone hardware would protect it. Implement `DeviceKey`
  for Android Keystore or the iOS Secure Enclave.
- A signature shows that a key signed the bytes. It does not prove that a camera
  captured them, or who owns the key.
- `identity: unknown` means the signer is not on your trust list.
- Certificate revocation is not checked, and embedded RFC 3161 timestamps are not
  verified against a separate TSA trust list.
- Changing the file breaks the signature. Re-encoding does this, and remuxing an MKV also drops the attachment.
- `unsign` keeps the media, but MP3, FLAC, TIFF-based and SVG files may not return
  byte for byte.
- `restore` does not work on TIFF or DNG, because signing rearranges those files.
  It refuses safely, so keep a signed copy if you need one.
- JPEG XL files must use the container format. Bare codestreams are refused.
- `ranges` reports an error for GIF, SVG, and JPEGs whose manifest exceeds one APP11 segment (~64 KiB), which do not keep a manifest in one block.
- Verification covers the media and the signed claims. Some JUMBF box length
  fields in the manifest are not signed, so a change there is not reported.
- MKV files with an existing Attachments element are refused unless it is last and has no CRC-32 element, and `SeekHead` is not updated.

## Phone design

This part is a design only. No phone implementation exists yet.

A camera app would create a P-256 key in Android Keystore or the iOS Secure
Enclave, then implement `DeviceKey` (using `keys::der_to_es256_raw` if the
hardware API returns ASN.1 DER signatures). The app returns the certificate
chain and asks the hardware to sign each message, so the private key never
leaves it. Signing happens right after capture with `sign_with` and
`SignOptions` (e.g. `DIGITAL_SOURCE_CAPTURE`, custom generator info, assertions,
an RFC 3161 TSA URL, and `reserve_size` for large attestation chains).

Proving that a real camera made a file needs hardware attestation as well.
A stable device key also lets anyone link files signed by that device, so a
privacy-sensitive app may prefer a new key for each file.

## Test

    cargo test
    cargo build
    scripts/smoke.sh

`examples/mkv_attach.rs` exercises the Matroska layer without C2PA. Run
`cargo test --no-default-features` to test the bare library build, and
`cargo check --features gui` to check the hybrid CLI+GUI build.

## License

`significant` is released under the [BSD Zero Clause License](LICENSE).
Dependencies keep their own licenses, listed in `THIRD-PARTY-LICENSES.txt` on each release.
