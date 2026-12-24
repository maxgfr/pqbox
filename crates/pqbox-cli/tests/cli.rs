//! End-to-end tests of the `pqbox` binary.

use std::fs;
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_pqbox")
}

/// A fresh, empty directory under the system temp dir, removed on drop.
struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static N: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!(
            "pqbox-cli-test-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run(args: &[&str], stdin: &[u8]) -> Output {
    let mut child = Command::new(bin())
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // A command that fails before reading its input (a refused suite, a bad argument) may exit
    // while the input is still being written: the write then fails with a broken pipe, which is
    // not an error here. The exit status and the output are what the callers check.
    if let Err(e) = child.stdin.take().unwrap().write_all(stdin) {
        assert_eq!(e.kind(), ErrorKind::BrokenPipe, "writing stdin: {e}");
    }
    child.wait_with_output().unwrap()
}

fn ok(args: &[&str], stdin: &[u8]) -> Vec<u8> {
    let out = run(args, stdin);
    assert!(
        out.status.success(),
        "pqbox {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    out.stdout
}

fn s(p: &Path) -> &str {
    p.to_str().unwrap()
}

#[test]
fn info_counts_raw_streams_and_validates_the_entire_base64_input() {
    let dir = key_directory();
    let msg = vec![0x42; 256 * 1024 + 1];
    let key = dir.path("k.pub");
    let raw = ok(&["seal", "--to", s(&key), "--raw"], &msg);
    let mut text = ok(&["seal", "--to", s(&key)], &msg);
    let path = dir.path("raw");
    fs::write(&path, &raw).unwrap();
    let info = ok(&["info"], &raw);
    assert!(String::from_utf8_lossy(&info).contains(&format!("size:    {} bytes ({} body)", raw.len(), raw.len() - 6)));
    assert_eq!(ok(&["info", s(&path)], b""), info);
    assert_eq!(ok(&["info"], &text), info);
    text.push(b'!');
    assert_eq!(run(&["info"], &text).status.code(), Some(2));
    assert_eq!(run(&["info"], b"PQB").status.code(), Some(2));
}

#[test]
fn closed_stdout_is_an_io_error_instead_of_a_panic() {
    let dir = key_directory();
    for args in [
        &["hash"][..],
        &["info", "k.pub"],
        &["selftest"],
        &["selftest", "--json"],
    ] {
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        let out = Command::new(bin())
            .args(args)
            .current_dir(&dir.0)
            .stdout(writer)
            .output()
            .unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{args:?}: {err}");
        assert!(err.starts_with("error: "), "{err}");
        assert!(!err.contains("panicked"), "{err}");
    }
}

#[cfg(unix)]
#[test]
fn read_errors_name_the_input_directory() {
    let dir = TempDir::new();
    for args in [&["hash", "-i"][..], &["info"]] {
        let out = Command::new(bin()).args(args).arg(&dir.0).output().unwrap();
        assert_eq!(out.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&out.stderr).contains(s(&dir.0)));
    }
}

#[cfg(unix)]
#[test]
fn long_valid_output_names_allow_staging_and_replacement() {
    let dir = TempDir::new();
    let prefix = dir.path(&"k".repeat(240));
    ok(&["keygen", "kem", "-o", s(&prefix)], b"");
    ok(&["keygen", "kem", "-o", s(&prefix), "--force"], b"");
    let file = dir.path(&"s".repeat(240));
    ok(
        &["seal", "--to", s(&prefix.with_extension("pub")), "-o", s(&file)],
        b"document",
    );
    assert_eq!(
        ok(
            &["open", "--key", s(&prefix.with_extension("sec")), "-i", s(&file)],
            b""
        ),
        b"document"
    );
    assert_eq!(entries(&dir).len(), 3);
}

#[cfg(unix)]
#[test]
fn output_never_replaces_a_socket() {
    use std::os::unix::{fs::FileTypeExt, net::UnixListener};
    let dir = key_directory();
    let socket = dir.path("sock.pub");
    let _listener = UnixListener::bind(&socket).unwrap();
    for args in [
        &["seal", "--to", "k.pub", "-o", "sock.pub"][..],
        &["keygen", "kem", "-o", "sock", "--force"],
    ] {
        let out = Command::new(bin()).args(args).current_dir(&dir.0).output().unwrap();
        assert_eq!(out.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&out.stderr).contains("not a regular file"));
        assert!(socket.metadata().unwrap().file_type().is_socket());
        assert!(!dir.path("sock.sec").exists());
    }
}

#[cfg(unix)]
#[test]
fn non_utf8_paths_reach_the_filesystem() {
    use std::os::unix::ffi::OsStrExt;
    let dir = key_directory();
    let input = dir.0.join(std::ffi::OsStr::from_bytes(b"input-\xff"));
    let output = dir.0.join(std::ffi::OsStr::from_bytes(b"box-\xfe"));
    let wrote = fs::write(&input, b"document");
    let hash = Command::new(bin()).args(["hash", "-i"]).arg(&input).output().unwrap();
    if wrote.is_err() {
        // Some filesystems (including APFS) reject the name. The diagnostic
        // should still come from opening the path, not argument parsing.
        assert_eq!(hash.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&hash.stderr).contains("input-"));
        return;
    }
    assert_eq!(hash.stdout, ok(&["hash"], b"document"));
    let sealed = Command::new(bin())
        .current_dir(&dir.0)
        .args(["seal", "--to", "k.pub", "-i"])
        .arg(&input)
        .arg("-o")
        .arg(&output)
        .output()
        .unwrap();
    assert!(sealed.status.success(), "{sealed:?}");
    assert_eq!(
        ok(&["open", "--key", s(&dir.path("k.sec"))], &fs::read(output).unwrap()),
        b"document"
    );
}

fn seal_open_round_trip(suite: &str, raw: bool) {
    let dir = TempDir::new();
    let prefix = dir.path("k");
    let mut args = vec!["keygen", "kem", "--suite", suite, "-o", s(&prefix)];
    if raw {
        args.push("--raw");
    }
    ok(&args, b"");
    let msg = b"attack at dawn\x00\xff";
    let pub_path = dir.path("k.pub");
    // Only pqbox-max is accepted by default; the other suites are allowed explicitly.
    let mut args = vec!["seal", "--allow-suite", suite, "--to", s(&pub_path)];
    if raw {
        args.push("--raw");
    }
    let sealed = ok(&args, msg);
    if raw {
        assert!(sealed.starts_with(b"PQB"));
    } else {
        assert!(sealed.ends_with(b"\n"));
    }
    let sec_path = dir.path("k.sec");
    let opened = ok(&["open", "--allow-suite", suite, "--key", s(&sec_path)], &sealed);
    assert_eq!(opened, msg);
}

#[test]
fn seal_open_xwing_base64() {
    seal_open_round_trip("xwing", false);
}

#[test]
fn seal_open_max_base64() {
    seal_open_round_trip("pqbox-max", false);
}

#[test]
fn seal_open_max_raw() {
    seal_open_round_trip("max", true);
}

#[cfg(feature = "paranoid")]
#[test]
fn seal_open_paranoid_raw() {
    seal_open_round_trip("paranoid", true);
}

#[test]
fn files_and_mixed_encodings() {
    let dir = TempDir::new();
    // Base64 keys, raw sealed box written to a file, then read back from a file.
    ok(&["keygen", "kem", "-o", s(&dir.path("k"))], b"");
    let input = dir.path("msg");
    fs::write(&input, b"hello file").unwrap();
    let boxed = dir.path("msg.box");
    ok(
        &[
            "seal",
            "--to",
            s(&dir.path("k.pub")),
            "-i",
            s(&input),
            "-o",
            s(&boxed),
            "--raw",
        ],
        b"",
    );
    let out = dir.path("msg.out");
    ok(
        &["open", "--key", s(&dir.path("k.sec")), "-i", s(&boxed), "-o", s(&out)],
        b"",
    );
    assert_eq!(fs::read(&out).unwrap(), b"hello file");
    let info = String::from_utf8(ok(&["info", s(&boxed)], b"")).unwrap();
    assert!(info.contains("sealed box") && info.contains("pqbox-max"), "{info}");
}

#[cfg(unix)]
#[test]
fn secret_key_is_private_and_not_overwritten() {
    use std::os::unix::fs::PermissionsExt;
    let dir = TempDir::new();
    let prefix = dir.path("k");
    ok(&["keygen", "sign", "-o", s(&prefix)], b"");
    let mode = fs::metadata(dir.path("k.sec")).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    let again = run(&["keygen", "sign", "-o", s(&prefix)], b"");
    assert_eq!(again.status.code(), Some(2));
    ok(&["keygen", "sign", "-o", s(&prefix), "--force"], b"");
}

#[cfg(unix)]
fn mode(p: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(p).unwrap().permissions().mode() & 0o777
}

#[cfg(unix)]
fn world_readable(p: &Path, contents: &[u8]) {
    use std::os::unix::fs::PermissionsExt;
    fs::write(p, contents).unwrap();
    fs::set_permissions(p, fs::Permissions::from_mode(0o644)).unwrap();
}

/// Every entry of a directory, sorted (to spot leftover temporary files).
fn entries(dir: &TempDir) -> Vec<String> {
    let mut v: Vec<String> = fs::read_dir(&dir.0)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    v.sort();
    v
}

/// Regression: `keygen --force` truncated an existing 0644 `.sec` in place and kept 0644.
#[cfg(unix)]
#[test]
fn keygen_force_replaces_a_world_readable_secret_key_with_a_private_one() {
    let dir = TempDir::new();
    let prefix = dir.path("k");
    world_readable(&dir.path("k.sec"), b"old secret");
    world_readable(&dir.path("k.pub"), b"old public");
    let again = run(&["keygen", "kem", "-o", s(&prefix)], b"");
    assert_eq!(again.status.code(), Some(2), "existing files need --force");
    assert_eq!(fs::read(dir.path("k.sec")).unwrap(), b"old secret");
    ok(&["keygen", "kem", "-o", s(&prefix), "--force"], b"");
    assert_eq!(mode(&dir.path("k.sec")), 0o600);
    assert_ne!(fs::read(dir.path("k.sec")).unwrap(), b"old secret");
    assert_eq!(entries(&dir), ["k.pub", "k.sec"]);
    // The new key works.
    let sealed = ok(&["seal", "--to", s(&dir.path("k.pub"))], b"hi");
    assert_eq!(ok(&["open", "--key", s(&dir.path("k.sec"))], &sealed), b"hi");
}

/// Regression: `open -o` wrote the plaintext with the umask's permissions (usually 0644), and
/// kept the permissions of a file it overwrote.
#[cfg(unix)]
#[test]
fn open_writes_plaintext_with_mode_0600() {
    let dir = TempDir::new();
    ok(&["keygen", "kem", "-o", s(&dir.path("k"))], b"");
    let sealed = ok(&["seal", "--to", s(&dir.path("k.pub"))], b"plaintext");
    let fresh = dir.path("fresh.txt");
    ok(&["open", "--key", s(&dir.path("k.sec")), "-o", s(&fresh)], &sealed);
    assert_eq!(fs::read(&fresh).unwrap(), b"plaintext");
    assert_eq!(mode(&fresh), 0o600);
    let existing = dir.path("existing.txt");
    world_readable(&existing, b"previous contents");
    ok(&["open", "--key", s(&dir.path("k.sec")), "-o", s(&existing)], &sealed);
    assert_eq!(fs::read(&existing).unwrap(), b"plaintext");
    assert_eq!(mode(&existing), 0o600);
    // A failed open leaves the previous file and no temporary file behind.
    let out = run(
        &["open", "--key", s(&dir.path("k.sec")), "-o", s(&existing)],
        b"garbage",
    );
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(fs::read(&existing).unwrap(), b"plaintext");
    assert_eq!(entries(&dir), ["existing.txt", "fresh.txt", "k.pub", "k.sec"]);
}

#[test]
fn keygen_refuses_before_writing_when_the_public_key_exists() {
    let dir = TempDir::new();
    fs::write(dir.path("k.pub"), b"someone else's key").unwrap();
    let out = run(&["keygen", "sign", "-o", s(&dir.path("k"))], b"");
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("already exists"));
    assert_eq!(entries(&dir), ["k.pub"]);
    assert_eq!(fs::read(dir.path("k.pub")).unwrap(), b"someone else's key");
}

/// Regression: `keygen --force` replaced the secret key, then failed on the public key: the old
/// secret key was lost and the new one sat next to an old public key.
#[test]
fn keygen_force_keeps_the_old_pair_when_a_key_cannot_be_written() {
    for blocked in ["k.pub", "k.sec"] {
        for kind in ["kem", "sign"] {
            let dir = TempDir::new();
            let prefix = dir.path("k");
            ok(&["keygen", kind, "-o", s(&prefix)], b"");
            let kept = if blocked == "k.pub" { "k.sec" } else { "k.pub" };
            let before = fs::read(dir.path(kept)).unwrap();
            fs::remove_file(dir.path(blocked)).unwrap();
            fs::create_dir(dir.path(blocked)).unwrap();
            let out = run(&["keygen", kind, "-o", s(&prefix), "--force"], b"");
            assert_eq!(out.status.code(), Some(2), "{blocked}");
            assert!(String::from_utf8_lossy(&out.stderr).contains(blocked));
            assert_eq!(fs::read(dir.path(kept)).unwrap(), before, "{blocked}: {kept} changed");
            assert!(dir.path(blocked).is_dir());
            assert_eq!(entries(&dir), ["k.pub", "k.sec"]);
        }
    }
}

/// The old pair is also kept when the last step, replacing the secret key, is refused. macOS can
/// make one file immutable without root.
#[cfg(target_os = "macos")]
#[test]
fn keygen_force_keeps_the_old_pair_when_one_file_is_immutable() {
    for locked in ["k.pub", "k.sec"] {
        let dir = TempDir::new();
        let prefix = dir.path("k");
        ok(&["keygen", "kem", "-o", s(&prefix)], b"");
        let read = |name| fs::read(dir.path(name)).unwrap();
        let before = (read("k.pub"), read("k.sec"));
        let chflags = |flag: &str| {
            let status = Command::new("chflags").args([flag, s(&dir.path(locked))]).status();
            assert!(status.unwrap().success());
        };
        chflags("uchg");
        let out = run(&["keygen", "kem", "-o", s(&prefix), "--force"], b"");
        chflags("nouchg");
        assert_eq!(out.status.code(), Some(2), "{locked}");
        assert!((read("k.pub"), read("k.sec")) == before, "{locked}: the pair changed");
        assert_eq!(entries(&dir), ["k.pub", "k.sec"], "{locked}");
    }
}

#[test]
fn keygen_force_writes_a_matching_pair_and_nothing_else() {
    let dir = TempDir::new();
    let prefix = dir.path("k");
    for present in [&["k.pub", "k.sec"][..], &["k.sec"], &["k.pub"], &[]] {
        for name in ["k.pub", "k.sec"] {
            let _ = fs::remove_file(dir.path(name));
        }
        for name in present {
            fs::write(dir.path(name), b"old").unwrap();
        }
        ok(&["keygen", "kem", "-o", s(&prefix), "--force"], b"");
        assert_eq!(entries(&dir), ["k.pub", "k.sec"], "over {present:?}");
        let sealed = ok(&["seal", "--to", s(&dir.path("k.pub"))], b"hi");
        assert_eq!(ok(&["open", "--key", s(&dir.path("k.sec"))], &sealed), b"hi");
    }
}

/// Every command that writes, with every file it reads: (command, option, file).
const READS: [(&str, &str, &str); 6] = [
    ("seal", "--to", "k.pub"),
    ("seal", "-i", "msg"),
    ("open", "--key", "k.sec"),
    ("open", "-i", "box"),
    ("sign", "--key", "s.sec"),
    ("sign", "-i", "msg"),
];

/// The keys k (KEM) and s (signing), a message `msg` and a sealed box `box`.
fn key_directory() -> TempDir {
    let dir = TempDir::new();
    ok(&["keygen", "kem", "-o", s(&dir.path("k"))], b"");
    ok(&["keygen", "sign", "-o", s(&dir.path("s"))], b"");
    fs::write(dir.path("msg"), b"message").unwrap();
    let sealed = ok(&["seal", "--to", s(&dir.path("k.pub"))], b"message");
    fs::write(dir.path("box"), sealed).unwrap();
    dir
}

/// Runs `command` with `output` as its output and checks that it is refused and changes nothing.
/// `option` is given as `alias` when there is one, and the other files under their own names.
fn output_is_refused(dir: &TempDir, command: &str, option: &str, alias: &Path, output: &Path) {
    let snapshot = || -> Vec<(String, Vec<u8>)> {
        entries(dir)
            .into_iter()
            .map(|n| (n.clone(), fs::read(dir.path(&n)).unwrap_or_default()))
            .collect()
    };
    let before = snapshot();
    let mut args = vec![command.to_string()];
    for (c, o, file) in READS {
        if c == command {
            let path = if o == option {
                alias.to_path_buf()
            } else {
                dir.path(file)
            };
            args.extend([o.to_string(), s(&path).to_string()]);
        }
    }
    args.extend(["-o".to_string(), s(output).to_string()]);
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let out = run(&args, b"");
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(
        snapshot() == before,
        "{args:?} changed the directory: {:?}",
        entries(dir)
    );
    assert_eq!(out.status.code(), Some(2), "{args:?}: {err}");
    assert!(err.contains("the output is the same file as"), "{args:?}: {err}");
}

/// Regression: `sign --key k.sec -o k.sec` replaced the secret key by a signature.
#[test]
fn an_output_is_never_a_file_the_command_reads() {
    let dir = key_directory();
    for (command, option, file) in READS {
        let path = dir.path(file);
        output_is_refused(&dir, command, option, &path, &path);
        // Another spelling of the same path.
        let detour = dir.0.join(".").join("..").join(dir.0.file_name().unwrap()).join(file);
        output_is_refused(&dir, command, option, &path, &detour);
        output_is_refused(&dir, command, option, &detour, &path);
    }
}

#[cfg(unix)]
#[test]
fn an_output_is_never_a_link_to_a_file_the_command_reads() {
    use std::os::unix::fs::symlink;
    for (command, option, file) in READS {
        let dir = key_directory();
        let path = dir.path(file);
        let (soft, hard) = (dir.path("soft"), dir.path("hard"));
        symlink(file, &soft).unwrap();
        fs::hard_link(&path, &hard).unwrap();
        for (alias, output) in [
            (&path, &soft),
            (&soft, &path),
            (&soft, &soft),
            (&path, &hard),
            (&hard, &path),
        ] {
            output_is_refused(&dir, command, option, alias, output);
        }
        // Through a link to the directory.
        symlink(".", dir.path("here")).unwrap();
        output_is_refused(&dir, command, option, &path, &dir.path("here").join(file));
    }
}

/// On a case-insensitive disk (the default on macOS and Windows), `K.SEC` is `k.sec`.
#[test]
fn an_output_is_never_another_case_of_a_file_the_command_reads() {
    let dir = key_directory();
    if !dir.path("K.SEC").exists() {
        return; // A case-sensitive disk: K.SEC is another file.
    }
    for (command, option, file) in READS {
        let upper = dir.path(&file.to_uppercase());
        output_is_refused(&dir, command, option, &dir.path(file), &upper);
        output_is_refused(&dir, command, option, &upper, &dir.path(file));
    }
}

/// The same through the shell: input from, and output to, a redirected file.
#[cfg(unix)]
#[test]
fn a_redirected_file_is_not_overwritten_either() {
    let dir = key_directory();
    let shell = |script: &str| {
        let out = Command::new("sh")
            .args(["-c", script, bin()])
            .current_dir(&dir.0)
            .output()
            .unwrap();
        (out.status.code(), String::from_utf8_lossy(&out.stderr).into_owned())
    };
    for (script, file) in [
        (r#""$0" seal --to k.pub -o msg < msg"#, "msg"),
        (r#""$0" open --key k.sec -o box < box"#, "box"),
        (r#""$0" sign --key s.sec -o msg < msg"#, "msg"),
        (r#""$0" sign --key s.sec -i msg >> s.sec"#, "s.sec"),
        (r#""$0" seal --to k.pub -i msg >> msg"#, "msg"),
        (r#""$0" open --key k.sec < box >> box"#, "box"),
    ] {
        let before = fs::read(dir.path(file)).unwrap();
        let (code, err) = shell(script);
        assert!(fs::read(dir.path(file)).unwrap() == before, "{script} changed {file}");
        assert_eq!(code, Some(2), "{script}: {err}");
        assert!(err.contains("the output is the same file as"), "{script}: {err}");
    }
    // Redirections to other files, pipes and devices are not concerned.
    for script in [
        r#""$0" sign --key s.sec < msg > sig && "$0" verify --key s.pub --sig sig -i msg"#,
        r#""$0" seal --to k.pub -i msg | "$0" open --key k.sec | cmp - msg"#,
        r#""$0" sign --key s.sec < /dev/null > /dev/null"#,
        r#""$0" seal --to k.pub < msg >> new && "$0" open --key k.sec < new | cmp - msg"#,
    ] {
        let (code, err) = shell(script);
        assert_eq!(code, Some(0), "{script}: {err}");
    }
}

#[test]
fn an_existing_unrelated_output_is_still_replaced() {
    let dir = key_directory();
    for (args, name) in [
        (["seal", "--to", "k.pub", "-i", "msg"], "new.box"),
        (["open", "--key", "k.sec", "-i", "box"], "new.txt"),
        (["sign", "--key", "s.sec", "-i", "msg"], "new.sig"),
    ] {
        let output = dir.path(name);
        // Same contents as the input: only the identity of the files counts.
        fs::copy(dir.path(args[4]), &output).unwrap();
        let (key, input) = (dir.path(args[2]), dir.path(args[4]));
        let before = fs::read(&output).unwrap();
        ok(&[args[0], args[1], s(&key), args[3], s(&input), "-o", s(&output)], b"");
        assert!(fs::read(&output).unwrap() != before, "{name}");
    }
    let out = run(&["sign", "--key", s(&dir.path("s.sec")), "-o", s(&dir.0)], b"m");
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("is a directory"));
}

/// Secrets get mode 0600 under every umask, also one that takes the owner's permissions away.
#[cfg(unix)]
#[test]
fn secrets_have_mode_0600_whatever_the_umask() {
    for umask in ["000", "022", "077", "277", "777"] {
        let dir = key_directory();
        let script = format!(
            r#"umask {umask}; "$0" keygen kem -o new && "$0" keygen kem -o k --force && "$0" open --key "$1" -i "$2" -o plain"#
        );
        // k.sec is replaced, so the box is opened with a copy of the old key.
        fs::copy(dir.path("k.sec"), dir.path("old.sec")).unwrap();
        let out = Command::new("sh")
            .args(["-c", &script, bin(), "old.sec", "box"])
            .current_dir(&dir.0)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{umask}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        for name in ["new.sec", "k.sec", "plain"] {
            assert_eq!(mode(&dir.path(name)), 0o600, "{name} under umask {umask}");
        }
    }
}

fn sign_verify(suite: &str) {
    let dir = TempDir::new();
    ok(&["keygen", "sign", "--suite", suite, "-o", s(&dir.path("s"))], b"");
    let sig = ok(
        &["sign", "--allow-suite", suite, "--key", s(&dir.path("s.sec"))],
        b"message",
    );
    let sig_path = dir.path("m.sig");
    fs::write(&sig_path, &sig).unwrap();
    let pk = dir.path("s.pub");
    let good = run(
        &["verify", "--allow-suite", suite, "--key", s(&pk), "--sig", s(&sig_path)],
        b"message",
    );
    assert_eq!(good.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&good.stderr).contains("OK"));
    let bad = run(
        &["verify", "--allow-suite", suite, "--key", s(&pk), "--sig", s(&sig_path)],
        b"messagE",
    );
    assert_eq!(bad.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&bad.stderr).contains("BAD signature"));

    // A raw signature with one flipped bit in the signature body is rejected too.
    let raw_sig_path = dir.path("m.rawsig");
    let raw_sig = ok(
        &["sign", "--allow-suite", suite, "--key", s(&dir.path("s.sec")), "--raw"],
        b"message",
    );
    let mut tampered = raw_sig.clone();
    let i = tampered.len() - 1;
    tampered[i] ^= 1;
    fs::write(&raw_sig_path, &raw_sig).unwrap();
    assert_eq!(
        run(
            &[
                "verify",
                "--allow-suite",
                suite,
                "--key",
                s(&pk),
                "--sig",
                s(&raw_sig_path)
            ],
            b"message"
        )
        .status
        .code(),
        Some(0)
    );
    fs::write(&raw_sig_path, &tampered).unwrap();
    assert_eq!(
        run(
            &[
                "verify",
                "--allow-suite",
                suite,
                "--key",
                s(&pk),
                "--sig",
                s(&raw_sig_path)
            ],
            b"message"
        )
        .status
        .code(),
        Some(1)
    );
}

#[test]
fn sign_verify_xwing() {
    sign_verify("xwing");
}

#[test]
fn sign_verify_max() {
    sign_verify("pqbox-max");
}

#[test]
fn hash_known_answers() {
    let out = ok(&["hash"], b"abc");
    assert_eq!(
        out,
        b"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\n"
    );
    let out = ok(&["hash", "--alg", "sha3-256"], b"abc");
    assert_eq!(
        out,
        b"3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532\n"
    );
    let out = ok(&["hash", "--alg", "blake3"], b"");
    assert_eq!(
        out,
        b"af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262\n"
    );
    assert_eq!(run(&["hash", "--alg", "md5"], b"").status.code(), Some(2));
}

#[test]
fn wrong_suite_and_wrong_kind_fail_with_exit_2() {
    let dir = TempDir::new();
    ok(&["keygen", "kem", "--suite", "xwing", "-o", s(&dir.path("x"))], b"");
    ok(&["keygen", "kem", "--suite", "pqbox-max", "-o", s(&dir.path("m"))], b"");
    ok(&["keygen", "sign", "-o", s(&dir.path("s"))], b"");
    let sealed = ok(
        &["seal", "--allow-suite", "xwing", "--to", s(&dir.path("x.pub"))],
        b"hi",
    );
    // Sealed to an xwing key, opened with a pqbox-max key.
    let out = run(
        &["open", "--allow-suite", "xwing", "--key", s(&dir.path("m.sec"))],
        &sealed,
    );
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).starts_with("error: suite mismatch"));
    // A signing key used to seal.
    let out = run(&["seal", "--to", s(&dir.path("s.pub"))], b"hi");
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("wrong pqbox object type"));
    // Garbage input.
    let out = run(&["open", "--key", s(&dir.path("m.sec"))], b"not base64 !!");
    assert_eq!(out.status.code(), Some(2));
    // Unknown suite name.
    let out = run(&["keygen", "kem", "--suite", "rsa", "-o", s(&dir.path("r"))], b"");
    assert_eq!(out.status.code(), Some(2));
}

/// Only pqbox-max objects are accepted unless another suite is allowed with `--allow-suite`.
#[test]
fn other_suites_need_allow_suite() {
    let dir = TempDir::new();
    ok(&["keygen", "kem", "--suite", "xwing", "-o", s(&dir.path("x"))], b"");
    ok(&["keygen", "sign", "--suite", "xwing", "-o", s(&dir.path("y"))], b"");
    let refused = |out: Output| {
        assert_eq!(out.status.code(), Some(2));
        let err = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(err.contains("suite xwing is not allowed"), "{err}");
    };
    refused(run(&["seal", "--to", s(&dir.path("x.pub"))], b"hi"));
    let sealed = ok(
        &["seal", "--allow-suite", "xwing", "--to", s(&dir.path("x.pub"))],
        b"hi",
    );
    refused(run(&["open", "--key", s(&dir.path("x.sec"))], &sealed));
    let opened = ok(
        &["open", "--allow-suite", "xwing", "--key", s(&dir.path("x.sec"))],
        &sealed,
    );
    assert_eq!(opened, b"hi");
    refused(run(&["sign", "--key", s(&dir.path("y.sec"))], b"m"));
    let sig = ok(
        &["sign", "--allow-suite", "xwing", "--key", s(&dir.path("y.sec"))],
        b"m",
    );
    fs::write(dir.path("m.sig"), &sig).unwrap();
    let (pk, sig) = (dir.path("y.pub"), dir.path("m.sig"));
    let verify = ["verify", "--key", s(&pk), "--sig", s(&sig)];
    refused(run(&verify, b"m"));
    let mut allowed = verify.to_vec();
    allowed.extend(["--allow-suite", "xwing"]);
    assert_eq!(run(&allowed, b"m").status.code(), Some(0));
    // An unknown suite name is an error, not ignored.
    let out = run(&["seal", "--allow-suite", "rsa", "--to", s(&dir.path("x.pub"))], b"hi");
    assert_eq!(out.status.code(), Some(2));
}

/// Without the `paranoid` build feature, the paranoid suite is refused as not compiled in.
#[cfg(not(feature = "paranoid"))]
#[test]
fn paranoid_needs_the_build_feature() {
    let dir = TempDir::new();
    let out = run(
        &["keygen", "kem", "--suite", "pqbox-paranoid", "-o", s(&dir.path("p"))],
        b"",
    );
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("not enabled in this build"));
    assert_eq!(entries(&dir), Vec::<String>::new());
}

#[test]
fn version_is_the_workspace_version() {
    let out = ok(&["--version"], b"");
    assert_eq!(
        String::from_utf8(out).unwrap().trim(),
        format!("pqbox {}", env!("CARGO_PKG_VERSION"))
    );
}

#[test]
fn selftest_passes() {
    let text = String::from_utf8(ok(&["selftest"], b"")).unwrap();
    let suites = [
        "pqbox-max",
        "xwing",
        #[cfg(feature = "suite-hqc")]
        "pqbox-hqc",
    ];
    assert!(
        text.contains(&format!("all {} checks passed", suites.len() * 3)),
        "{text}"
    );
    for suite in suites {
        assert_eq!(
            text.lines()
                .filter(|l| l.starts_with("ok") && l.contains(suite))
                .count(),
            3,
            "{text}"
        );
    }

    let json = String::from_utf8(ok(&["selftest", "--json"], b"")).unwrap();
    let report: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(report["ok"], true);
    assert_eq!(report["version"], env!("CARGO_PKG_VERSION"));
    let checks = report["checks"].as_array().unwrap();
    assert_eq!(checks.len(), suites.len() * 3);
    assert!(checks.iter().all(|c| c["ok"] == true && c["error"].is_null()));
}

#[cfg(feature = "suite-hqc")]
#[test]
fn seal_open_hqc_raw_and_base64() {
    seal_open_round_trip("hqc", true);
    seal_open_round_trip("pqbox-hqc", false);
}

#[cfg(not(feature = "suite-hqc"))]
#[test]
fn hqc_needs_the_build_feature() {
    let dir = TempDir::new();
    let out = run(&["keygen", "kem", "--suite", "pqbox-hqc", "-o", s(&dir.path("p"))], b"");
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("cargo feature `suite-hqc`"));
    assert!(entries(&dir).is_empty());
}
