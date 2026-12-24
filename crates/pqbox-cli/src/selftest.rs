//! `pqbox selftest`: a quick, offline check that this build works, for package managers and
//! post-install smoke tests. For `pqbox-max`, `xwing` and HQC (if compiled in) it runs a sealed-box round trip and a
//! signature round trip with fresh keys, checks that a tampered box and a tampered signature are
//! refused, and replays the frozen known answers embedded in the binary (`selftest_kat.json`, the
//! same bytes as `crates/pqbox-core/tests/vectors/pqbox/kat.json`).

use std::io::{self, Write};
use std::time::Instant;

use pqbox::{Suite, SuitePolicy, hash, kem, seal, sign};
use rand_core::{TryCryptoRng, TryRng, UnwrapErr, utils};
use serde_json::{Value, json};

/// The frozen known answers, embedded at build time.
const KAT: &str = include_str!("selftest_kat.json");

fn kat_for(suite: Suite) -> &'static str {
    #[cfg(feature = "suite-hqc")]
    if suite == Suite::Hqc {
        return include_str!("selftest_hqc_kat.json");
    }
    let _ = suite;
    KAT
}

/// The suites checked: all but pqbox-paranoid (which takes seconds to minutes).
const SUITES: &[Suite] = &[
    Suite::Max,
    Suite::XWing,
    #[cfg(feature = "suite-hqc")]
    Suite::Hqc,
];

type Check = Result<(), String>;
type CheckFn = fn(Suite, &Value) -> Check;

/// One named check and its outcome.
struct Outcome {
    suite: &'static str,
    name: &'static str,
    result: Check,
    micros: u128,
}

/// Runs every check and prints the report (text or JSON). Returns whether all of them passed.
pub fn run(as_json: bool, mut out: impl Write) -> io::Result<bool> {
    let mut outcomes = Vec::new();
    for &suite in SUITES {
        let kat = serde_json::from_str::<Value>(kat_for(suite));
        let checks: [(&'static str, CheckFn); 3] = [
            ("seal/open round trip, tampered box refused", seal_round_trip),
            ("sign/verify round trip, tampered signature refused", sign_round_trip),
            ("frozen known answers", known_answers),
        ];
        for (name, check) in checks {
            let start = Instant::now();
            let result = match &kat {
                Ok(doc) => check(suite, doc),
                Err(e) => Err(format!("embedded known answers: {e}")),
            };
            outcomes.push(Outcome {
                suite: suite.name(),
                name,
                result,
                micros: start.elapsed().as_micros(),
            });
        }
    }
    let ok = outcomes.iter().all(|o| o.result.is_ok());
    if as_json {
        let checks: Vec<Value> = outcomes
            .iter()
            .map(|o| {
                json!({
                    "suite": o.suite,
                    "check": o.name,
                    "ok": o.result.is_ok(),
                    "error": o.result.as_ref().err(),
                    "micros": o.micros,
                })
            })
            .collect();
        let report = json!({
            "version": env!("CARGO_PKG_VERSION"),
            "ok": ok,
            "checks": checks,
        });
        writeln!(out, "{report}")?;
    } else {
        for o in &outcomes {
            match &o.result {
                Ok(()) => writeln!(out, "ok    {:<10} {} ({} ms)", o.suite, o.name, o.micros / 1000)?,
                Err(e) => writeln!(out, "FAIL  {:<10} {}: {e}", o.suite, o.name)?,
            }
        }
        let failed = outcomes.iter().filter(|o| o.result.is_err()).count();
        if ok {
            writeln!(
                out,
                "pqbox {} selftest: all {} checks passed",
                env!("CARGO_PKG_VERSION"),
                outcomes.len()
            )?;
        } else {
            writeln!(
                out,
                "pqbox {} selftest: {failed} of {} checks FAILED",
                env!("CARGO_PKG_VERSION"),
                outcomes.len()
            )?;
        }
    }
    out.flush()?;
    Ok(ok)
}

fn sys_rng() -> UnwrapErr<getrandom::SysRng> {
    UnwrapErr(getrandom::SysRng)
}

fn err(context: &str) -> impl Fn(pqbox::Error) -> String + '_ {
    move |e| format!("{context}: {e}")
}

fn ensure(condition: bool, message: &str) -> Check {
    if condition { Ok(()) } else { Err(message.to_string()) }
}

/// Flips the low bit of the byte at `index` (counted from the end when negative).
fn flipped(data: &[u8], index: isize) -> Vec<u8> {
    let mut out = data.to_vec();
    let i = if index < 0 {
        out.len().checked_sub(index.unsigned_abs())
    } else {
        Some(index.unsigned_abs())
    };
    if let Some(byte) = i.and_then(|i| out.get_mut(i)) {
        *byte ^= 1;
    }
    out
}

/// The header is 6 bytes ("PQB", version, type, suite); bodies start right after it.
const BODY: isize = 6;

fn seal_round_trip(suite: Suite, _: &Value) -> Check {
    let policy = SuitePolicy::only(suite);
    let mut rng = sys_rng();
    let sk = kem::SecretKey::generate(suite, &mut rng).map_err(err("key generation"))?;
    let message = b"pqbox selftest: sealed box round trip";
    let sealed = seal::seal(sk.public_key(), message, &mut rng).map_err(err("seal"))?;
    let opened = seal::open_with_policy(&sk, &sealed, policy).map_err(err("open"))?;
    ensure(opened.as_slice() == message, "open returned a different plaintext")?;
    // A flipped bit in the encapsulated key, in the ciphertext body and in the tag must all be
    // refused, as must a box opened with another key.
    for index in [BODY, BODY + 40, -20, -1] {
        let tampered = flipped(&sealed, index);
        ensure(
            seal::open_with_policy(&sk, &tampered, policy).is_err(),
            &format!("a box tampered at byte {index} was opened"),
        )?;
    }
    let other = kem::SecretKey::generate(suite, &mut rng).map_err(err("key generation"))?;
    ensure(
        seal::open_with_policy(&other, &sealed, policy).is_err(),
        "a box was opened with the wrong secret key",
    )
}

fn sign_round_trip(suite: Suite, _: &Value) -> Check {
    let mut rng = sys_rng();
    let sk = sign::SecretKey::generate(suite, &mut rng).map_err(err("key generation"))?;
    let message = b"pqbox selftest: signature round trip";
    let sig = sk.sign(message, &mut rng).map_err(err("sign"))?;
    let pk = sk.public_key();
    pk.verify(message, &sig).map_err(err("verify"))?;
    ensure(
        pk.verify(b"another message", &sig).is_err(),
        "a signature verified for another message",
    )?;
    // Flip a bit in the first component, in the middle and in the classical component at the end.
    let bytes = sig.to_bytes();
    let middle = isize::try_from(bytes.len() / 2).unwrap_or(BODY);
    for index in [BODY, middle, -1] {
        let tampered = flipped(&bytes, index);
        let refused = match sign::Signature::from_bytes_with_policy(&tampered, SuitePolicy::only(suite)) {
            Ok(s) => pk.verify(message, &s).is_err(),
            Err(_) => true,
        };
        ensure(refused, &format!("a signature tampered at byte {index} verified"))?;
    }
    Ok(())
}

fn known_answers(suite: Suite, doc: &Value) -> Check {
    let policy = SuitePolicy::only(suite);
    let v = doc["suites"]
        .as_array()
        .and_then(|all| all.iter().find(|v| v["suite"].as_str() == Some(suite.name())))
        .ok_or_else(|| format!("no known answers for {suite}"))?;
    let (k, sl, sg) = (&v["kem"], &v["seal"], &v["sign"]);

    // KEM: parse the frozen key, decapsulate, and re-encapsulate with the same randomness.
    let sk = kem::SecretKey::from_bytes_with_policy(&hex(k, "secret_key")?, policy).map_err(err("KEM secret key"))?;
    let pk = sk.public_key().to_bytes();
    ensure(
        hash::sha3_256(&pk)[..] == hex(k, "public_key_sha3_256")?[..],
        "KEM public key fingerprint differs",
    )?;
    let ct_bytes = hex(k, "ciphertext")?;
    let ct = kem::Ciphertext::from_bytes_with_policy(&ct_bytes, policy).map_err(err("KEM ciphertext"))?;
    let ss = hex(k, "shared_secret")?;
    let decapsulated = sk.decapsulate(&ct).map_err(err("decapsulate"))?;
    ensure(
        decapsulated.as_bytes()[..] == ss[..],
        "decapsulated shared secret differs",
    )?;
    let (ct2, ss2) = sk
        .public_key()
        .encapsulate(&mut DetRng::new(text(k, "encaps_label")?))
        .map_err(err("encapsulate"))?;
    ensure(ct2.to_bytes() == ct_bytes, "re-encapsulated ciphertext differs")?;
    ensure(ss2.as_bytes()[..] == ss[..], "re-encapsulated shared secret differs")?;

    // Sealed box: open, and re-seal with the same randomness.
    let sealed = hex(sl, "sealed")?;
    let plaintext = hex(sl, "plaintext")?;
    let opened = seal::open_with_policy(&sk, &sealed, policy).map_err(err("open"))?;
    ensure(*opened == plaintext, "opened plaintext differs")?;
    let resealed =
        seal::seal(sk.public_key(), &plaintext, &mut DetRng::new(text(sl, "label")?)).map_err(err("seal"))?;
    ensure(resealed == sealed, "re-sealed box differs")?;

    // Composite signature: verify, and re-sign with the same randomness.
    let ssk =
        sign::SecretKey::from_bytes_with_policy(&hex(sg, "secret_key")?, policy).map_err(err("signing secret key"))?;
    let spk =
        sign::PublicKey::from_bytes_with_policy(&hex(sg, "public_key")?, policy).map_err(err("signing public key"))?;
    ensure(ssk.public_key() == &spk, "signing public key differs")?;
    let message = hex(sg, "message")?;
    let sig_bytes = hex(sg, "signature")?;
    let sig = sign::Signature::from_bytes_with_policy(&sig_bytes, policy).map_err(err("signature"))?;
    spk.verify(&message, &sig).map_err(err("verify"))?;
    ensure(
        spk.verify(b"another message", &sig).is_err(),
        "frozen signature verified for another message",
    )?;
    let resigned = ssk
        .sign(&message, &mut DetRng::new(text(sg, "label")?))
        .map_err(err("sign"))?;
    ensure(resigned.to_bytes() == sig_bytes, "re-signed signature differs")
}

fn text<'a>(v: &'a Value, key: &str) -> Result<&'a str, String> {
    v[key].as_str().ok_or_else(|| format!("known answers: missing {key}"))
}

fn hex(v: &Value, key: &str) -> Result<Vec<u8>, String> {
    let bad = || format!("known answers: {key} is not hex");
    let nibble = |c: u8| char::from(c).to_digit(16).and_then(|d| u8::try_from(d).ok());
    let (pairs, rest) = text(v, key)?.as_bytes().as_chunks::<2>();
    if !rest.is_empty() {
        return Err(bad());
    }
    pairs
        .iter()
        .map(|&[hi, lo]| nibble(hi).zip(nibble(lo)).map(|(h, l)| h << 4 | l).ok_or_else(bad))
        .collect()
}

/// The deterministic RNG the frozen known answers were generated with (see
/// `crates/pqbox-core/tests/common/det_rng.rs`): SHA3-256 in counter mode, block `i` =
/// `SHA3-256("pqbox-kat-rng" || u64_le(len(label)) || label || u64_le(i))`. Replaying it must give
/// back the frozen ciphertexts, boxes and signatures byte for byte. Never use it for anything else.
struct DetRng {
    label: Vec<u8>,
    counter: u64,
    block: [u8; 32],
    used: usize,
}

impl DetRng {
    fn new(label: &str) -> Self {
        Self {
            label: label.as_bytes().to_vec(),
            counter: 0,
            block: [0; 32],
            used: 32,
        }
    }

    fn refill(&mut self) {
        let mut input = Vec::with_capacity(13 + 8 + self.label.len() + 8);
        input.extend_from_slice(b"pqbox-kat-rng");
        input.extend_from_slice(&(self.label.len() as u64).to_le_bytes());
        input.extend_from_slice(&self.label);
        input.extend_from_slice(&self.counter.to_le_bytes());
        self.block = hash::sha3_256(&input);
        self.counter += 1;
        self.used = 0;
    }
}

impl TryRng for DetRng {
    type Error = std::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        utils::next_word_via_fill(self)
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        utils::next_word_via_fill(self)
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
        for byte in dest {
            if self.used >= self.block.len() {
                self.refill();
            }
            *byte = self.block.get(self.used).copied().unwrap_or_default();
            self.used += 1;
        }
        Ok(())
    }
}

impl TryCryptoRng for DetRng {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_check_passes() {
        assert!(run(true, io::sink()).unwrap());
    }

    /// The embedded known answers are the frozen ones, unchanged.
    #[test]
    fn embedded_known_answers_match_the_frozen_vectors() {
        let frozen =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../pqbox-core/tests/vectors/pqbox/kat.json");
        let Ok(frozen) = std::fs::read_to_string(frozen) else {
            // A packaged crate has no workspace around it.
            return;
        };
        let frozen: Value = serde_json::from_str(&frozen).unwrap();
        for &suite in SUITES {
            let embedded: Value = serde_json::from_str(kat_for(suite)).unwrap();
            let embedded = embedded["suites"].as_array().unwrap();
            let pick = |v: &Value| {
                v["suites"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|s| s["suite"] == suite.name())
                    .cloned()
                    .unwrap()
            };
            let mine = embedded.iter().find(|s| s["suite"] == suite.name()).unwrap();
            assert_eq!(*mine, pick(&frozen), "{suite}");
        }
    }

    #[test]
    fn tampering_is_detected() {
        let doc: Value = serde_json::from_str(KAT).unwrap();
        let mut bad = doc.clone();
        let sig = bad["suites"][0]["sign"]["signature"].as_str().unwrap().to_string();
        let last = if sig.ends_with('0') { '1' } else { '0' };
        bad["suites"][0]["sign"]["signature"] = Value::from(format!("{}{last}", &sig[..sig.len() - 1]));
        let suite = Suite::from_name(doc["suites"][0]["suite"].as_str().unwrap()).unwrap();
        assert!(known_answers(suite, &doc).is_ok());
        assert!(known_answers(suite, &bad).is_err());
    }
}
