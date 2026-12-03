//! `pqbox`: command-line front end of the pqbox post-quantum toolkit.
#![forbid(unsafe_code)]

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use base64ct::{Base64, Encoding};
use clap::{Parser, Subcommand, ValueEnum};
use pqbox::format::{self, Kind};
use pqbox::{Suite, hash, kem, sign};
use rand_core::UnwrapErr;
use zeroize::Zeroizing;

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

#[derive(Subcommand)]
enum Command {
    /// Generate a key pair: writes PREFIX.pub and PREFIX.sec.
    Keygen {
        /// Key type.
        #[arg(value_enum)]
        kind: KeyType,
        /// Suite: xwing (compat), pqbox-max (default) or pqbox-paranoid.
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
    },
    /// Open a sealed box with a KEM secret key.
    Open {
        /// Secret key file.
        #[arg(long)]
        key: PathBuf,
        /// Input file ("-" for stdin).
        #[arg(short, long, default_value = "-")]
        input: String,
        /// Output file ("-" for stdout).
        #[arg(short, long, default_value = "-")]
        output: String,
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

fn read_input(path: &str) -> Res<Vec<u8>> {
    let mut buf = Vec::new();
    if path == "-" {
        io::stdin().read_to_end(&mut buf)?;
    } else {
        File::open(path)
            .map_err(|e| format!("{path}: {e}"))?
            .read_to_end(&mut buf)?;
    }
    Ok(buf)
}

fn write_output(path: &str, data: &[u8]) -> Res<()> {
    if path == "-" {
        let mut out = io::stdout().lock();
        out.write_all(data)?;
        out.flush()?;
    } else {
        fs::write(path, data).map_err(|e| format!("{path}: {e}"))?;
    }
    Ok(())
}

/// Raw bytes, or base64 text with a trailing newline.
fn encode(data: &[u8], raw: bool) -> Vec<u8> {
    if raw {
        data.to_vec()
    } else {
        let mut s = Base64::encode_string(data).into_bytes();
        s.push(b'\n');
        s
    }
}

/// Raw if it starts with the `PQB` magic, otherwise base64 (surrounding whitespace ignored).
fn decode(data: &[u8]) -> Res<Vec<u8>> {
    if data.starts_with(&format::MAGIC) {
        return Ok(data.to_vec());
    }
    let text = std::str::from_utf8(data)
        .map_err(|_| "input is neither a raw pqbox object nor base64 text")?
        .trim_ascii();
    Base64::decode_vec(text).map_err(|_| "input is neither a raw pqbox object nor base64 text".into())
}

fn read_object(path: &Path) -> Res<Zeroizing<Vec<u8>>> {
    let data = Zeroizing::new(fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?);
    Ok(Zeroizing::new(decode(&data)?))
}

fn create_new(path: &Path, force: bool, secret: bool) -> Res<File> {
    let mut opts = OpenOptions::new();
    opts.write(true);
    if force {
        opts.create(true).truncate(true);
    } else {
        opts.create_new(true);
    }
    #[cfg(unix)]
    if secret {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    #[cfg(not(unix))]
    let _ = secret;
    opts.open(path).map_err(|e| {
        if e.kind() == io::ErrorKind::AlreadyExists {
            Failure::from(format!("{} already exists (use --force to overwrite)", path.display()))
        } else {
            Failure::from(format!("{}: {e}", path.display()))
        }
    })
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
    let mut sec_file = create_new(&sec_path, force, true)?;
    let mut pub_file = create_new(&pub_path, force, false)?;
    sec_file.write_all(&Zeroizing::new(encode(&secret, raw)))?;
    pub_file.write_all(&encode(&public, raw))?;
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
        Command::Seal { to, input, output, raw } => {
            let pk = kem::PublicKey::from_bytes(&read_object(&to)?)?;
            let pt = Zeroizing::new(read_input(&input)?);
            let sealed = pqbox::seal(&pk, &pt, &mut rng())?;
            write_output(&output, &encode(&sealed, raw))
        }
        Command::Open { key, input, output } => {
            let sk = kem::SecretKey::from_bytes(&read_object(&key)?)?;
            let sealed = decode(&read_input(&input)?)?;
            let pt = Zeroizing::new(pqbox::open(&sk, &sealed)?);
            write_output(&output, &pt)
        }
        Command::Sign {
            key,
            input,
            output,
            raw,
        } => {
            let sk = sign::SecretKey::from_bytes(&read_object(&key)?)?;
            let msg = read_input(&input)?;
            let sig = sk.sign(&msg, &mut rng())?;
            write_output(&output, &encode(&sig.to_bytes(), raw))
        }
        Command::Verify { key, sig, input } => {
            let pk = sign::PublicKey::from_bytes(&read_object(&key)?)?;
            let sig = sign::Signature::from_bytes(&read_object(&sig)?)?;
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
            let data = Zeroizing::new(decode(&read_input(&file)?)?);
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
