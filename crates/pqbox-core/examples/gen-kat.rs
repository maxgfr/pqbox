//! Generates the frozen pqbox known-answer vectors in `tests/vectors/pqbox/`:
//!
//! ```sh
//! cargo run -p pqbox --example gen-kat --features paranoid,suite-hqc
//! ```
//!
//! Every key, encapsulation, sealed box and signature is derived from a labelled deterministic RNG
//! (`tests/common/det_rng.rs`), so a run reproduces the committed files byte for byte. They were
//! generated once and are checked, independently of key generation, by `tests/pqbox_kat.rs`, the
//! Python tests and the JavaScript tests: a change to a combiner, the sealed-box construction,
//! the composite signature framing or a serialization breaks them.
//!
//! The `pqbox-paranoid` KEM secret key (1.3 MB) is written to its own binary file; the JSON holds
//! everything else, as hex.

#[path = "../tests/common/det_rng.rs"]
mod det_rng;

use std::fs;
use std::path::Path;

use det_rng::DetRng;
use pqbox::{Suite, SuitePolicy, kem, seal, sign};
use serde_json::{Map, Value, json};
use sha3::{Digest, Sha3_256};

const PLAINTEXT: &[u8] = b"pqbox frozen known-answer test: sealed box";
const MESSAGE: &[u8] = b"pqbox frozen known-answer test: composite signature";

fn hex(b: &[u8]) -> String {
    use std::fmt::Write as _;
    b.iter().fold(String::new(), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    })
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/pqbox");
    fs::create_dir_all(&dir)?;
    let mut suites = Vec::new();
    for suite in Suite::ALL {
        let name = suite.name();
        let label = |what: &str| format!("{name}/{what}");

        let sk = kem::SecretKey::generate(suite, &mut DetRng::new(&label("kem-keygen")))?;
        let pk = sk.public_key().to_bytes();
        let (ct, ss) = sk.public_key().encapsulate(&mut DetRng::new(&label("kem-encaps")))?;
        let sealed = seal::seal(sk.public_key(), PLAINTEXT, &mut DetRng::new(&label("seal")))?;
        assert_eq!(*seal::open_with_policy(&sk, &sealed, SuitePolicy::ALL)?, PLAINTEXT);

        let mut kem = Map::new();
        kem.insert("keygen_label".into(), label("kem-keygen").into());
        if suite == Suite::Paranoid {
            let file = format!("{name}-kem.sec");
            fs::write(dir.join(&file), &*sk.to_bytes())?;
            kem.insert("secret_key_file".into(), file.into());
        } else {
            kem.insert("secret_key".into(), hex(&sk.to_bytes()).into());
            kem.insert("public_key".into(), hex(&pk).into());
        }
        kem.insert("public_key_sha3_256".into(), hex(&Sha3_256::digest(&pk)).into());
        kem.insert("encaps_label".into(), label("kem-encaps").into());
        kem.insert("ciphertext".into(), hex(&ct.to_bytes()).into());
        kem.insert("shared_secret".into(), hex(ss.as_bytes()).into());

        let signer = sign::SecretKey::generate(suite, &mut DetRng::new(&label("sign-keygen")))?;
        let sig = signer.sign(MESSAGE, &mut DetRng::new(&label("sign")))?;
        signer.public_key().verify(MESSAGE, &sig)?;

        suites.push(json!({
            "suite": name,
            "kem": kem,
            "seal": {
                "label": label("seal"),
                "plaintext": hex(PLAINTEXT),
                "sealed": hex(&sealed),
            },
            "sign": {
                "keygen_label": label("sign-keygen"),
                "secret_key": hex(&signer.to_bytes()),
                "public_key": hex(&signer.public_key().to_bytes()),
                "label": label("sign"),
                "message": hex(MESSAGE),
                "signature": hex(&sig.to_bytes()),
            },
        }));
    }
    let doc = json!({
        "comment": "Frozen pqbox known answers, generated once by `cargo run -p pqbox --example gen-kat --features paranoid,suite-hqc`. Do not edit or regenerate: a change means the wire format or a construction changed.",
        "rng": "SHA3-256 counter mode: block i = SHA3-256(\"pqbox-kat-rng\" || u64_le(len(label)) || label || u64_le(i)), see tests/common/det_rng.rs",
        "suites": Value::Array(suites),
    });
    fs::write(dir.join("kat.json"), serde_json::to_string_pretty(&doc)? + "\n")?;
    println!("wrote {}", dir.display());
    Ok(())
}
