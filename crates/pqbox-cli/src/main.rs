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
        /// Overwrite existing files. If anything fails, the existing pair is left as it was.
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
        /// Output file ("-" for stdout). It cannot be a file the command reads.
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
        /// Output file ("-" for stdout). A file is replaced atomically and gets mode 0600. It
        /// cannot be a file the command reads.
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
        /// Output file ("-" for stdout). It cannot be a file the command reads.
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

/// A file that a command reads or writes: a path, or a standard stream.
enum Endpoint<'a> {
    File(&'a Path),
    Stdin,
    Stdout,
}

impl<'a> Endpoint<'a> {
    /// The input of a command: stdin for `-`.
    fn input(path: &'a str) -> Self {
        if path == "-" {
            Self::Stdin
        } else {
            Self::File(Path::new(path))
        }
    }

    /// The device and inode: the same for every name of a file (another spelling on a
    /// case-insensitive disk, a symbolic or hard link). A stream has one when it is redirected
    /// from or to a regular file, not when it is a pipe or a terminal.
    #[cfg(unix)]
    fn inode(&self) -> Option<(u64, u64)> {
        use std::os::fd::AsFd;
        use std::os::unix::fs::MetadataExt;
        let stream = |fd: std::os::fd::BorrowedFd| {
            let meta = File::from(fd.try_clone_to_owned().ok()?).metadata().ok()?;
            meta.is_file().then_some(meta)
        };
        let meta = match self {
            Self::File(path) => fs::metadata(path).ok(),
            Self::Stdin => stream(io::stdin().as_fd()),
            Self::Stdout => stream(io::stdout().as_fd()),
        }?;
        Some((meta.dev(), meta.ino()))
    }

    /// Elsewhere only the canonical path counts. A hard link is then not recognized, but replacing
    /// it leaves the file under its other name.
    #[cfg(not(unix))]
    fn inode(&self) -> Option<(u64, u64)> {
        None
    }

    fn canonical(&self) -> Option<PathBuf> {
        match self {
            Self::File(path) => fs::canonicalize(path).ok(),
            Self::Stdin | Self::Stdout => None,
        }
    }

    fn is_same_file(&self, other: &Self) -> bool {
        (self.inode().is_some() && self.inode() == other.inode())
            || (self.canonical().is_some() && self.canonical() == other.canonical())
    }
}

/// Refuses an output that is one of the files the command reads, before anything is read or
/// written: `sign --key k.sec -o k.sec` would replace the secret key by a signature.
fn check_output(output: &str, reads: &[(&str, Endpoint)]) -> Res<()> {
    let out = if output == "-" {
        Endpoint::Stdout
    } else {
        let path = Path::new(output);
        match fs::metadata(path) {
            Ok(m) if m.is_dir() => return Err(format!("{output}: is a directory").into()),
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            // What is there cannot be told, so neither can whether it is safe to replace.
            Err(e) => return Err(format!("{output}: {e}").into()),
        }
        Endpoint::File(path)
    };
    match reads.iter().find(|(_, read)| out.is_same_file(read)) {
        Some((what, _)) => Err(format!("the output is the same file as the {what}: choose another output").into()),
        None => Ok(()),
    }
}

/// Writes to stdout (`-`) or to a file, atomically, replacing any existing file.
/// `secret` outputs (decrypted plaintext) get mode 0600. Call [`check_output`] first.
fn write_output(path: &str, data: &[u8], secret: bool) -> Res<()> {
    if path == "-" {
        let mut out = io::stdout().lock();
        out.write_all(data)?;
        out.flush()?;
        Ok(())
    } else {
        Pending::write(Path::new(path), data, secret)?.place(true)
    }
}

/// An unused hidden name next to `path`, ending in `.<extension>`.
fn hidden_name(path: &Path, extension: &str) -> io::Result<PathBuf> {
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "not a file path"))?;
    let mut hidden = std::ffi::OsString::from(".");
    hidden.push(name);
    hidden.push(format!(".{:016x}.{extension}", rand_core::Rng::next_u64(&mut rng())));
    Ok(path.with_file_name(hidden))
}

/// Creates a fresh temporary file next to `path`, with mode 0600 on Unix when `secret`.
fn create_temp(path: &Path, secret: bool) -> io::Result<(PathBuf, File)> {
    let mut attempts = 0;
    loop {
        let tmp = hidden_name(path, "tmp")?;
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

/// A complete new file, flushed to disk under a temporary name in the directory of its target.
/// [`place`](Self::place) moves it there in one step, so a crash leaves either the old file or the
/// complete new one; dropping it instead removes it.
///
/// A secret has mode 0600 from its creation: it never sits on disk with wider permissions, even
/// when it replaces an existing file that had them.
struct Pending<'a> {
    tmp: PathBuf,
    target: &'a Path,
}

impl<'a> Pending<'a> {
    fn write(target: &'a Path, data: &[u8], secret: bool) -> Res<Self> {
        let describe = |e: io::Error| Failure::from(format!("{}: {e}", target.display()));
        let (tmp, mut file) = create_temp(target, secret).map_err(describe)?;
        let pending = Self { tmp, target };
        // A umask can only have removed permissions, and the owner's are given back. Filesystems
        // without permissions may refuse; the file is then as private as they can make it.
        #[cfg(unix)]
        if secret {
            use std::os::unix::fs::PermissionsExt;
            let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
        }
        let written = file.write_all(data).and_then(|()| file.sync_all());
        drop(file); // Windows does not remove or rename an open file.
        written.map_err(describe)?;
        Ok(pending)
    }

    /// Moves the file to its target. Without `overwrite`, only if the target does not exist yet.
    fn place(&self, overwrite: bool) -> Res<()> {
        let target = self.target;
        let placed = if overwrite {
            fs::rename(&self.tmp, target)
        } else {
            // hard_link fails with AlreadyExists instead of replacing the target. Filesystems
            // without hard links fall back to a rename after an existence check.
            match fs::hard_link(&self.tmp, target) {
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Err(e),
                Err(_) if target.symlink_metadata().is_ok() => Err(io::ErrorKind::AlreadyExists.into()),
                Err(_) => fs::rename(&self.tmp, target),
                Ok(()) => Ok(()),
            }
        };
        placed.map_err(|e| {
            if e.kind() == io::ErrorKind::AlreadyExists {
                exists(target)
            } else {
                Failure::from(format!("{}: {e}", target.display()))
            }
        })?;
        // Persist the rename itself (best effort: not every platform can sync a directory).
        #[cfg(unix)]
        if let Some(dir) = target.parent().filter(|d| !d.as_os_str().is_empty()) {
            let _ = File::open(dir).and_then(|d| d.sync_all());
        }
        Ok(())
    }
}

impl Drop for Pending<'_> {
    fn drop(&mut self) {
        // Does nothing once the file was renamed into place.
        let _ = fs::remove_file(&self.tmp);
    }
}

fn exists(path: &Path) -> Failure {
    format!("{} already exists (use --force to overwrite)", path.display()).into()
}

/// Puts a new key pair in place, or, on any failure, leaves the files as they were.
///
/// The public key goes first and the secret key last, in one rename: the old secret key is only
/// ever replaced by the last step, once its new public key is there. If that step fails, the old
/// public key, kept under a hidden name until then, is put back.
fn place_pair(public: &Pending, secret: &Pending, overwrite: bool) -> Res<()> {
    let target = public.target;
    let describe = |e: io::Error| Failure::from(format!("{}: {e}", target.display()));
    let old = if overwrite && target.symlink_metadata().is_ok() {
        let old = hidden_name(target, "old").map_err(describe)?;
        // A second name, so that the public key is never missing; without hard links, it is moved.
        fs::hard_link(target, &old)
            .or_else(|_| fs::rename(target, &old))
            .map_err(describe)?;
        Some(old)
    } else {
        None
    };
    let mut public_placed = false;
    let result = public.place(overwrite).and_then(|()| {
        public_placed = true;
        secret.place(overwrite)
    });
    let undone = match (&result, &old) {
        (Err(_), Some(old)) => fs::rename(old, target),
        (Err(_), None) if public_placed => fs::remove_file(target),
        _ => Ok(()),
    };
    match (result, undone) {
        (Err(e), Err(undo_error)) => Err(format!(
            "{}; {} may now hold a new public key that matches no secret key, and could not be put back ({undo_error}){}",
            e.message,
            target.display(),
            old.map_or(String::new(), |old| format!(": the old one is {}", old.display())),
        )
        .into()),
        (result, _) => {
            // Renaming a file over another name of itself does nothing, so the second name of the
            // old public key goes away here in every case.
            if let Some(old) = old {
                let _ = fs::remove_file(old);
            }
            result
        }
    }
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
    // Refuse before writing anything.
    for p in [&sec_path, &pub_path] {
        if !force && p.symlink_metadata().is_ok() {
            return Err(exists(p));
        }
        if p.is_dir() {
            return Err(format!("{}: is a directory", p.display()).into());
        }
    }
    let secret = Pending::write(&sec_path, &encode(&secret, raw), true)?;
    let public = Pending::write(&pub_path, &encode(&public, raw), false)?;
    place_pair(&public, &secret, force)?;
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
            check_output(
                &output,
                &[
                    ("recipient's public key (--to)", Endpoint::File(&to)),
                    ("input", Endpoint::input(&input)),
                ],
            )?;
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
            check_output(
                &output,
                &[
                    ("secret key (--key)", Endpoint::File(&key)),
                    ("input", Endpoint::input(&input)),
                ],
            )?;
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
            check_output(
                &output,
                &[
                    ("secret key (--key)", Endpoint::File(&key)),
                    ("input", Endpoint::input(&input)),
                ],
            )?;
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

#[cfg(test)]
mod tests {
    use super::*;

    /// An empty directory with its own prefix for a key pair, removed on drop.
    struct Dir(PathBuf);

    impl Dir {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("pqbox-cli-unit-{}-{name}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        /// Every file of the directory with its contents, sorted.
        fn files(&self) -> Vec<(String, String)> {
            let mut files: Vec<_> = fs::read_dir(&self.0)
                .unwrap()
                .map(|e| e.unwrap())
                .map(|e| {
                    let name = e.file_name().into_string().unwrap();
                    (name, fs::read_to_string(e.path()).unwrap_or_else(|_| "?".into()))
                })
                .collect();
            files.sort();
            files
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn named(files: &[(&str, &str)]) -> Vec<(String, String)> {
        files.iter().map(|(a, b)| ((*a).into(), (*b).into())).collect()
    }

    /// Places a new pair whose secret or public key cannot be moved into place: its temporary file
    /// is gone, which fails the rename as a full disk or a refused permission would.
    fn place_broken_pair(dir: &Dir, broken: &str, overwrite: bool) -> Failure {
        let (public_path, secret_path) = (dir.0.join("k.pub"), dir.0.join("k.sec"));
        let public = Pending::write(&public_path, b"new public", false).ok().unwrap();
        let secret = Pending::write(&secret_path, b"new secret", true).ok().unwrap();
        fs::remove_file(if broken == "public" { &public.tmp } else { &secret.tmp }).unwrap();
        place_pair(&public, &secret, overwrite).expect_err("the pair cannot be placed")
    }

    #[test]
    fn a_failed_replacement_leaves_the_old_pair_whole() {
        for broken in ["public", "secret"] {
            let dir = Dir::new(&format!("replace-{broken}"));
            fs::write(dir.0.join("k.pub"), "old public").unwrap();
            fs::write(dir.0.join("k.sec"), "old secret").unwrap();
            let failure = place_broken_pair(&dir, broken, true);
            assert_eq!(failure.code, 2);
            assert_eq!(
                dir.files(),
                named(&[("k.pub", "old public"), ("k.sec", "old secret")]),
                "{broken}"
            );
        }
    }

    #[test]
    fn a_failed_first_pair_leaves_nothing() {
        for broken in ["public", "secret"] {
            for overwrite in [false, true] {
                let dir = Dir::new(&format!("first-{broken}-{overwrite}"));
                place_broken_pair(&dir, broken, overwrite);
                assert_eq!(dir.files(), [], "{broken}, overwrite: {overwrite}");
            }
        }
    }

    /// Without --force, a file that appears after the first check is not replaced.
    #[test]
    fn a_pair_never_replaces_a_file_without_overwrite() {
        for name in ["k.pub", "k.sec"] {
            let dir = Dir::new(&format!("race-{name}"));
            let (public_path, secret_path) = (dir.0.join("k.pub"), dir.0.join("k.sec"));
            let public = Pending::write(&public_path, b"new public", false).ok().unwrap();
            let secret = Pending::write(&secret_path, b"new secret", true).ok().unwrap();
            fs::write(dir.0.join(name), "someone else's").unwrap();
            let failure = place_pair(&public, &secret, false).unwrap_err();
            assert!(failure.message.contains("already exists"), "{}", failure.message);
            drop((public, secret));
            assert_eq!(dir.files(), named(&[(name, "someone else's")]));
        }
    }
}
