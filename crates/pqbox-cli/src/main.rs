//! `pqbox`: command-line front end of the pqbox post-quantum toolkit.
#![forbid(unsafe_code)]

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use base64ct::{Base64, Encoding};
use clap::{Args, Parser, Subcommand, ValueEnum};
use pqbox::format::{self, Kind};
use pqbox::{Suite, SuitePolicy, hash, kem, sign};
use rand_core::UnwrapErr;
use zeroize::Zeroizing;

mod selftest;

/// Post-quantum sealed boxes, hybrid signatures and hashing.
#[derive(Parser)]
#[command(name = "pqbox", version, about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Clone, Copy, ValueEnum)]
enum KeyType {
    /// A KEM key pair, for `seal` and `open`.
    Kem,
    /// A signing key pair, for `sign` and `verify`.
    Sign,
}

/// The suites a command accepts in the keys, signatures and sealed boxes it reads.
#[derive(Args)]
struct Policy {
    /// Also accept objects of this suite (xwing, pqbox-paranoid, or pqbox-hqc); repeatable. Only pqbox-max
    /// is accepted by default.
    #[arg(long = "allow-suite", value_name = "SUITE")]
    allow_suite: Vec<String>,
}

impl Policy {
    fn get(&self) -> Res<SuitePolicy> {
        Ok(SuitePolicy::DEFAULT.allow_names(self.allow_suite.iter().map(String::as_str))?)
    }
}

#[derive(Subcommand)]
enum Command {
    /// Generate a key pair: writes PREFIX.pub and PREFIX.sec (mode 0600).
    Keygen {
        /// Key type.
        #[arg(value_enum)]
        kind: KeyType,
        /// Suite: xwing (compat), pqbox-max (default), pqbox-paranoid (feature
        /// `paranoid`), or experimental pqbox-hqc (feature `suite-hqc`).
        #[arg(long, default_value = "pqbox-max")]
        suite: String,
        /// Output prefix.
        #[arg(short, long)]
        out: PathBuf,
        /// Write raw bytes instead of base64.
        #[arg(long)]
        raw: bool,
        /// Overwrite existing files.
        #[arg(long)]
        force: bool,
    },
    /// Seal data to a KEM public key.
    Seal {
        /// Recipient public key file.
        #[arg(long)]
        to: PathBuf,
        /// Input file ("-" for stdin).
        #[arg(short, long, default_value = "-")]
        input: String,
        /// Output file ("-" for stdout).
        #[arg(short, long, default_value = "-")]
        output: String,
        /// Write raw bytes instead of base64.
        #[arg(long)]
        raw: bool,
        #[command(flatten)]
        policy: Policy,
    },
    /// Open a sealed box with a KEM secret key.
    Open {
        /// Secret key file.
        #[arg(long)]
        key: PathBuf,
        /// Input file ("-" for stdin).
        #[arg(short, long, default_value = "-")]
        input: String,
        /// Output file ("-" for stdout). A file is replaced atomically and gets mode 0600.
        #[arg(short, long, default_value = "-")]
        output: String,
        #[command(flatten)]
        policy: Policy,
    },
    /// Sign data with a signing secret key.
    Sign {
        /// Secret key file.
        #[arg(long)]
        key: PathBuf,
        /// Input file ("-" for stdin).
        #[arg(short, long, default_value = "-")]
        input: String,
        /// Output file ("-" for stdout).
        #[arg(short, long, default_value = "-")]
        output: String,
        /// Write raw bytes instead of base64.
        #[arg(long)]
        raw: bool,
        #[command(flatten)]
        policy: Policy,
    },
    /// Verify a signature: exit 0 if valid, 1 if not, 2 on other errors.
    Verify {
        /// Signer public key file.
        #[arg(long)]
        key: PathBuf,
        /// Signature file.
        #[arg(long)]
        sig: PathBuf,
        /// Input file ("-" for stdin).
        #[arg(short, long, default_value = "-")]
        input: String,
        #[command(flatten)]
        policy: Policy,
    },
    /// Hash data and print the digest in hex.
    Hash {
        /// Algorithm: sha256, sha3-256 or blake3.
        #[arg(long, default_value = "sha256")]
        alg: String,
        /// Input file ("-" for stdin).
        #[arg(short, long, default_value = "-")]
        input: String,
    },
    /// Show the type and suite of a pqbox object.
    Info {
        /// Object file ("-" for stdin).
        #[arg(default_value = "-")]
        file: String,
    },
    /// Check this build offline in about a second: seal/open and sign/verify round trips and
    /// tamper detection for pqbox-max and xwing, plus the frozen known answers built into the
    /// binary. Exit 0 if every check passes, 1 if not.
    Selftest {
        /// Print the report as one JSON object.
        #[arg(long)]
        json: bool,
    },
}

/// A failure, with the exit code it maps to.
struct Failure {
    code: u8,
    message: String,
}

impl<E: std::fmt::Display> From<E> for Failure {
    fn from(e: E) -> Self {
        Self {
            code: 2,
            message: e.to_string(),
        }
    }
}

type Res<T> = Result<T, Failure>;

fn rng() -> UnwrapErr<getrandom::SysRng> {
    UnwrapErr(getrandom::SysRng)
}

/// Reads all of `reader` into a zeroizing buffer. `read_to_end` would grow a plain `Vec` by
/// reallocation, leaving copies of a plaintext in freed memory; here every outgrown buffer is
/// wiped before it is freed.
fn read_all(mut reader: impl Read, size_hint: usize) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut buf = Zeroizing::new(Vec::with_capacity(size_hint.saturating_add(1).max(8192)));
    let mut chunk = Zeroizing::new([0u8; 8192]);
    loop {
        let n = match reader.read(&mut chunk[..]) {
            Ok(0) => return Ok(buf),
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        let data = chunk.get(..n).unwrap_or_default();
        if buf.len() + n > buf.capacity() {
            let mut bigger = Zeroizing::new(Vec::with_capacity((buf.len() + n).saturating_mul(2)));
            bigger.extend_from_slice(&buf);
            buf = bigger;
        }
        buf.extend_from_slice(data);
    }
}

/// Reads a file, or stdin for `-`, into a zeroizing buffer (inputs may be plaintext).
fn read_input(path: &str) -> Res<Zeroizing<Vec<u8>>> {
    if path == "-" {
        Ok(read_all(io::stdin().lock(), 0)?)
    } else {
        let file = File::open(path).map_err(|e| format!("{path}: {e}"))?;
        let size = file.metadata().map_or(0, |m| usize::try_from(m.len()).unwrap_or(0));
        Ok(read_all(file, size).map_err(|e| format!("{path}: {e}"))?)
    }
}

/// Writes to stdout (`-`) or to a file through [`write_file`], replacing any existing file.
/// `secret` outputs (decrypted plaintext) get mode 0600.
fn write_output(path: &str, data: &[u8], secret: bool) -> Res<()> {
    if path == "-" {
        let mut out = io::stdout().lock();
        out.write_all(data)?;
        out.flush()?;
        Ok(())
    } else {
        write_file(Path::new(path), data, secret, true)
    }
}

/// Creates a fresh temporary file next to `path`, with mode 0600 on Unix when `secret`.
fn create_temp(path: &Path, secret: bool) -> io::Result<(PathBuf, File)> {
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "not a file path"))?;
    let dir = match path.parent() {
        Some(d) if !d.as_os_str().is_empty() => d,
        _ => Path::new("."),
    };
    let mut attempts = 0;
    loop {
        let mut tmp_name = std::ffi::OsString::from(".");
        tmp_name.push(name);
        tmp_name.push(format!(".{:016x}.tmp", rand_core::Rng::next_u64(&mut rng())));
        let tmp = dir.join(tmp_name);
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        if secret {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        #[cfg(not(unix))]
        let _ = secret;
        match opts.open(&tmp) {
            Ok(f) => return Ok((tmp, f)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists && attempts < 8 => attempts += 1,
            Err(e) => return Err(e),
        }
    }
}

/// Writes `data` to `path` atomically: into a new temporary file in the same directory (mode 0600
/// from its creation when `secret`), flushed to disk, then renamed over `path`. Without
/// `overwrite`, the file is linked into place only if `path` does not exist yet.
///
/// A secret therefore never sits on disk with wider permissions than 0600, even when it replaces
/// an existing file that had them, and a crash leaves either the old file or the complete new one.
fn write_file(path: &Path, data: &[u8], secret: bool, overwrite: bool) -> Res<()> {
    let describe = |e: io::Error| {
        if e.kind() == io::ErrorKind::AlreadyExists {
            Failure::from(format!("{} already exists (use --force to overwrite)", path.display()))
        } else {
            Failure::from(format!("{}: {e}", path.display()))
        }
    };
    let (tmp, mut file) = create_temp(path, secret).map_err(describe)?;
    let written = file.write_all(data).and_then(|()| file.sync_all());
    drop(file);
    let placed = written.and_then(|()| {
        if overwrite {
            fs::rename(&tmp, path)
        } else {
            // hard_link fails with AlreadyExists instead of replacing the target. Filesystems
            // without hard links fall back to a rename after an existence check.
            match fs::hard_link(&tmp, path) {
                Ok(()) => fs::remove_file(&tmp),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Err(e),
                Err(_) if path.symlink_metadata().is_ok() => Err(io::ErrorKind::AlreadyExists.into()),
                Err(_) => fs::rename(&tmp, path),
            }
        }
    });
    if let Err(e) = placed {
        let _ = fs::remove_file(&tmp);
        return Err(describe(e));
    }
    // Persist the rename itself (best effort: not every platform can sync a directory).
    #[cfg(unix)]
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        let _ = File::open(dir).and_then(|d| d.sync_all());
    }
    Ok(())
}

/// Raw bytes, or base64 text with a trailing newline, in a zeroizing buffer of the exact size
/// (secret keys go through here, so no reallocation may leave a copy behind).
fn encode(data: &[u8], raw: bool) -> Zeroizing<Vec<u8>> {
    if raw {
        return Zeroizing::new(data.to_vec());
    }
    let len = Base64::encoded_len(data);
    let mut out = Zeroizing::new(vec![0u8; len + 1]);
    if let Some((text, newline)) = out.split_at_mut_checked(len) {
        // Cannot fail: the buffer has exactly the encoded length.
        let _ = Base64::encode(data, text);
        newline.fill(b'\n');
    }
    out
}

/// Raw if it starts with the `PQB` magic, otherwise base64 (surrounding whitespace ignored). The
/// result is zeroizing: it may be a secret key.
fn decode(data: &[u8]) -> Res<Zeroizing<Vec<u8>>> {
    if data.starts_with(&format::MAGIC) {
        return Ok(Zeroizing::new(data.to_vec()));
    }
    let text = std::str::from_utf8(data)
        .map_err(|_| "input is neither a raw pqbox object nor base64 text")?
        .trim_ascii();
    Base64::decode_vec(text)
        .map(Zeroizing::new)
        .map_err(|_| "input is neither a raw pqbox object nor base64 text".into())
}

fn read_object(path: &Path) -> Res<Zeroizing<Vec<u8>>> {
    let file = File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let size = file.metadata().map_or(0, |m| usize::try_from(m.len()).unwrap_or(0));
    let data = read_all(file, size).map_err(|e| format!("{}: {e}", path.display()))?;
    decode(&data)
}

fn with_ext(prefix: &Path, ext: &str) -> PathBuf {
    let mut s = prefix.as_os_str().to_owned();
    s.push(".");
    s.push(ext);
    PathBuf::from(s)
}

fn keygen(kind: KeyType, suite: &str, out: &Path, raw: bool, force: bool) -> Res<()> {
    let suite = Suite::from_name(suite)?;
    let (public, secret) = match kind {
        KeyType::Kem => {
            let sk = kem::SecretKey::generate(suite, &mut rng())?;
            (sk.public_key().to_bytes(), sk.to_bytes())
        }
        KeyType::Sign => {
            let sk = sign::SecretKey::generate(suite, &mut rng())?;
            (sk.public_key().to_bytes(), sk.to_bytes())
        }
    };
    let pub_path = with_ext(out, "pub");
    let sec_path = with_ext(out, "sec");
    if !force {
        // Refuse before writing anything, so a clash on the public key leaves no secret behind.
        for p in [&sec_path, &pub_path] {
            if p.symlink_metadata().is_ok() {
                return Err(format!("{} already exists (use --force to overwrite)", p.display()).into());
            }
        }
    }
    write_file(&sec_path, &encode(&secret, raw), true, force)?;
    write_file(&pub_path, &encode(&public, raw), false, force)?;
    eprintln!("wrote {} and {} ({suite})", pub_path.display(), sec_path.display());
    Ok(())
}

fn run(cli: Cli) -> Res<()> {
    match cli.command {
        Command::Keygen {
            kind,
            suite,
            out,
            raw,
            force,
        } => keygen(kind, &suite, &out, raw, force),
        Command::Seal {
            to,
            input,
            output,
            raw,
            policy,
        } => {
            let pk = kem::PublicKey::from_bytes_with_policy(&read_object(&to)?, policy.get()?)?;
            let pt = read_input(&input)?;
            let sealed = pqbox::seal(&pk, &pt, &mut rng())?;
            write_output(&output, &encode(&sealed, raw), false)
        }
        Command::Open {
            key,
            input,
            output,
            policy,
        } => {
            let policy = policy.get()?;
            let sk = kem::SecretKey::from_bytes_with_policy(&read_object(&key)?, policy)?;
            let sealed = decode(&read_input(&input)?)?;
            let pt = pqbox::open_with_policy(&sk, &sealed, policy)?;
            write_output(&output, &pt, true)
        }
        Command::Sign {
            key,
            input,
            output,
            raw,
            policy,
        } => {
            let sk = sign::SecretKey::from_bytes_with_policy(&read_object(&key)?, policy.get()?)?;
            let msg = read_input(&input)?;
            let sig = sk.sign(&msg, &mut rng())?;
            write_output(&output, &encode(&sig.to_bytes(), raw), false)
        }
        Command::Verify {
            key,
            sig,
            input,
            policy,
        } => {
            let policy = policy.get()?;
            let pk = sign::PublicKey::from_bytes_with_policy(&read_object(&key)?, policy)?;
            let sig = sign::Signature::from_bytes_with_policy(&read_object(&sig)?, policy)?;
            let msg = read_input(&input)?;
            match pk.verify(&msg, &sig) {
                Ok(()) => {
                    eprintln!("OK");
                    Ok(())
                }
                Err(pqbox::Error::BadSignature) => Err(Failure {
                    code: 1,
                    message: "BAD signature".into(),
                }),
                Err(e) => Err(e.into()),
            }
        }
        Command::Hash { alg, input } => {
            let alg = hash::Algorithm::from_name(&alg)?;
            let mut hasher = hash::Hasher::new(alg);
            let mut reader: Box<dyn Read> = if input == "-" {
                Box::new(io::stdin().lock())
            } else {
                Box::new(File::open(&input).map_err(|e| format!("{input}: {e}"))?)
            };
            let mut buf = vec![0u8; 64 * 1024];
            loop {
                let n = reader.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                hasher.update(buf.get(..n).unwrap_or_default());
            }
            let hex: String = hasher.finalize().iter().map(|b| format!("{b:02x}")).collect();
            println!("{hex}");
            Ok(())
        }
        Command::Info { file } => {
            let data = decode(&read_input(&file)?)?;
            let (h, body) = format::parse(&data)?;
            let suite = if h.kind == Kind::AeadCiphertext {
                pqbox::aead::Algorithm::from_id(h.suite)?.name().to_string()
            } else {
                Suite::from_id(h.suite)?.name().to_string()
            };
            println!("type:    {}", h.kind.name());
            println!("suite:   {suite}");
            println!("version: {}", h.version);
            println!("size:    {} bytes ({} body)", data.len(), body.len());
            Ok(())
        }
        Command::Selftest { json } => {
            if selftest::run(json) {
                Ok(())
            } else {
                Err(Failure {
                    code: 1,
                    message: "selftest FAILED".into(),
                })
            }
        }
    }
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(f) => {
            if f.code == 1 {
                eprintln!("{}", f.message);
            } else {
                eprintln!("error: {}", f.message);
            }
            ExitCode::from(f.code)
        }
    }
}
