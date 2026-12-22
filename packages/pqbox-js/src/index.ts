/**
 * pqbox: a post-quantum crypto toolkit compiled from Rust to WebAssembly.
 *
 * Every function is synchronous: the WebAssembly module is embedded and instantiated when this
 * module is imported. Binary values are `Uint8Array`s; anything that does not hold bytes (a
 * string, an `ArrayBuffer`) throws a `PqboxError` with code `InvalidParams`. Serialized keys,
 * ciphertexts, signatures and sealed boxes carry pqbox's versioned `PQB` header and are
 * interchangeable with the Rust crate, the Python package and the CLI.
 *
 * Suite policy: the functions that read keys, ciphertexts, signatures or sealed boxes accept
 * `pqbox-max` objects only, unless other suites are listed in their `allowSuites` option; anything
 * else throws a `PqboxError` with code `SuiteNotAllowed`. `xwing` is for compatibility;
 * `pqbox-paranoid` and `pqbox-hqc` are experimental; HQC uses a pinned draft backend.
 *
 * Secrets handed to or returned by JavaScript live in the JavaScript heap, which cannot be wiped
 * reliably; see THREAT_MODEL.md.
 */
import * as wasm from "./generated/pqbox_wasm.js";
import wasmBase64 from "./generated/wasm-bytes.js";

function decodeBase64(b64: string): Uint8Array {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

wasm.initSync({ module: decodeBase64(wasmBase64) });

/** Every suite, by name. */
export const SUITES = ["xwing", "pqbox-max", "pqbox-paranoid", "pqbox-hqc"] as const;
/** A cipher suite name. `xwing` is for compatibility only; `pqbox-max` is the default. */
export type Suite = (typeof SUITES)[number];
/** The default suite: ML-KEM-1024 + ECDH P-384, ML-DSA-87 + ECDSA P-384. */
export const DEFAULT_SUITE: Suite = "pqbox-max";

/** AEAD algorithm names. */
export type AeadAlgorithm = "xchacha20poly1305" | "aes256gcm";
/** Hash algorithm names. */
export type HashAlgorithm = "sha256" | "sha3-256" | "blake3";

/** Machine-readable error codes (the Rust `Error::code()` values). */
export type ErrorCode =
  | "BadMagic"
  | "UnsupportedVersion"
  | "UnknownKind"
  | "UnknownSuite"
  | "SuiteNotEnabled"
  | "SuiteNotAllowed"
  | "SuiteMismatch"
  | "WrongKind"
  | "InvalidLength"
  | "InvalidKey"
  | "Decrypt"
  | "BadSignature"
  | "InvalidParams"
  | "InvalidPasswordHash"
  | "PasswordMismatch"
  | "Internal";

/** Every error raised by pqbox. `code` is stable; `message` is for humans. */
export class PqboxError extends Error {
  readonly code: ErrorCode;

  constructor(code: ErrorCode, message: string) {
    super(message);
    this.name = "PqboxError";
    this.code = code;
  }
}

function call<T>(f: () => T): T {
  try {
    return f();
  } catch (e) {
    if (e instanceof PqboxError) throw e;
    const msg = e instanceof Error ? e.message : String(e);
    const sep = msg.indexOf(": ");
    const code = (sep > 0 ? msg.slice(0, sep) : "Internal") as ErrorCode;
    throw new PqboxError(code, sep > 0 ? msg.slice(sep + 2) : msg);
  }
}

/** Largest HKDF-SHA-256 output, in bytes (255 blocks of 32). */
export const HKDF_MAX_LENGTH = 8160;

/**
 * Checks that a numeric option is an integer in `0..=max` before it reaches WebAssembly, where a
 * negative or fractional number would otherwise be converted to a huge unsigned integer.
 */
function intOption(value: number | undefined, fallback: number, max: number, what: string): number {
  const v = value ?? fallback;
  if (typeof v !== "number" || !Number.isInteger(v) || v < 0 || v > max) {
    throw new PqboxError("InvalidParams", `invalid parameter: ${what}`);
  }
  return v;
}

const utf8 = new TextEncoder();
const none = new Uint8Array();

// The internal type of a typed array: unlike `instanceof`, it also recognizes the arrays of
// another realm (an iframe, a Node.js `vm` context, jsdom), and it cannot be faked.
const typedArrayTag = Object.getOwnPropertyDescriptor(
  Object.getPrototypeOf(Uint8Array.prototype) as object,
  Symbol.toStringTag,
)?.get as (this: unknown) => string | undefined;

const isByte = (v: unknown): boolean => Number.isInteger(v) && (v as number) >= 0 && (v as number) <= 255;

/**
 * Checks that a value really holds bytes before it reaches WebAssembly. The generated glue copies
 * `value.length` elements of whatever it is given: a string would become zero bytes (an all-zero
 * key), an `ArrayBuffer` an empty input, a wider typed array its truncated elements.
 *
 * Any other array or array-like object (a wider typed array, `arguments`) is copied into a
 * `Uint8Array` when every element is an integer from 0 to 255: nothing is lost there.
 */
function bytes(value: Uint8Array, what: string): Uint8Array {
  const tag = typedArrayTag.call(value);
  if (tag === "Uint8Array" || tag === "Uint8ClampedArray" || tag === "Int8Array") return value;
  const length: unknown = typeof value === "object" && value !== null ? value.length : undefined;
  if (Number.isInteger(length) && (length as number) >= 0) {
    // Every element is checked before the copy is allocated: an object can claim any length.
    let n = 0;
    while (n < (length as number) && isByte(value[n])) n++;
    if (n === length) {
      const copy = new Uint8Array(n);
      for (let i = 0; i < n; i++) copy[i] = value[i]!;
      return copy;
    }
  }
  throw new PqboxError("InvalidParams", `invalid parameter: ${what} must be a Uint8Array`);
}

/** An optional byte input: empty when it is not given. */
function optionalBytes(value: Uint8Array | null | undefined, what: string): Uint8Array {
  return value === undefined || value === null ? none : bytes(value, what);
}

/**
 * Refuses anything but an options object. Bytes in any form (an array, a view, an `ArrayBuffer`,
 * an array-like object) or a string passed in its place would be ignored, and associated data
 * silently dropped.
 */
function optionsObject<T extends object>(options: T): T {
  if (Object.prototype.toString.call(options) !== "[object Object]" || 0 in options) {
    throw new PqboxError("InvalidParams", "invalid parameter: options must be an object");
  }
  return options;
}

/**
 * Runs `f` on the bytes of a password. A string is UTF-8 encoded into a temporary buffer that is
 * overwritten with zeros afterwards (a caller's `Uint8Array` is left alone).
 */
function withPassword<T>(password: string | Uint8Array, f: (pw: Uint8Array) => T): T {
  if (typeof password !== "string") return f(bytes(password, "password"));
  const pw = utf8.encode(password);
  try {
    return f(pw);
  } finally {
    pw.fill(0);
  }
}

/** The `allowSuites` option of the functions that read pqbox objects. */
export interface SuiteOptions {
  /**
   * Suites accepted in addition to `pqbox-max`, which is always accepted. By default only
   * `pqbox-max` objects are read; other suites must be listed here.
   */
  allowSuites?: readonly Suite[];
}

function allowed(options: SuiteOptions): string[] {
  const list = options.allowSuites ?? [];
  if (!Array.isArray(list) || !list.every((s) => typeof s === "string")) {
    throw new PqboxError("InvalidParams", "invalid parameter: allowSuites must be an array of suite names");
  }
  return [...list];
}

/** A key pair: both halves serialized with the `PQB` header. */
export interface KeyPair {
  publicKey: Uint8Array;
  secretKey: Uint8Array;
}

/** The result of a KEM encapsulation. */
export interface Encapsulation {
  ciphertext: Uint8Array;
  sharedSecret: Uint8Array;
}

/** The library version. */
export function version(): string {
  return wasm.version();
}

/** Generates a KEM key pair (`pqbox-paranoid` takes seconds: Classic McEliece key generation). */
export function kemKeygen(suite: Suite = DEFAULT_SUITE): KeyPair {
  return call(() => wasm.kemKeygen(suite) as KeyPair);
}

/** Encapsulates a fresh 32-byte shared secret to a KEM public key. */
export function kemEncapsulate(publicKey: Uint8Array, options: SuiteOptions = {}): Encapsulation {
  const allow = allowed(options);
  return call(() => wasm.kemEncapsulate(bytes(publicKey, "publicKey"), allow) as Encapsulation);
}

/** Recovers the shared secret from a KEM ciphertext. */
export function kemDecapsulate(secretKey: Uint8Array, ciphertext: Uint8Array, options: SuiteOptions = {}): Uint8Array {
  const allow = allowed(options);
  return call(() => wasm.kemDecapsulate(bytes(secretKey, "secretKey"), bytes(ciphertext, "ciphertext"), allow));
}

/** Generates a composite signing key pair. */
export function signKeygen(suite: Suite = DEFAULT_SUITE): KeyPair {
  return call(() => wasm.signKeygen(suite) as KeyPair);
}

/** Signs a message with every component of the key's suite. */
export function sign(secretKey: Uint8Array, message: Uint8Array, options: SuiteOptions = {}): Uint8Array {
  const allow = allowed(options);
  return call(() => wasm.sign(bytes(secretKey, "secretKey"), bytes(message, "message"), allow));
}

/**
 * Verifies a composite signature. Returns `false` when any component fails; throws
 * `PqboxError` for malformed input, a suite mismatch or a suite that is not allowed. Always check
 * the returned value, and never use a signature as a unique identifier (see THREAT_MODEL.md).
 */
export function verify(
  publicKey: Uint8Array,
  message: Uint8Array,
  signature: Uint8Array,
  options: SuiteOptions = {},
): boolean {
  const allow = allowed(options);
  return call(() =>
    wasm.verify(bytes(publicKey, "publicKey"), bytes(message, "message"), bytes(signature, "signature"), allow),
  );
}

/** Seals a message to a KEM public key (anonymous sender). */
export function seal(publicKey: Uint8Array, plaintext: Uint8Array, options: SuiteOptions = {}): Uint8Array {
  const allow = allowed(options);
  return call(() => wasm.seal(bytes(publicKey, "publicKey"), bytes(plaintext, "plaintext"), allow));
}

/** Opens a sealed box with the recipient's KEM secret key. */
export function open(secretKey: Uint8Array, sealed: Uint8Array, options: SuiteOptions = {}): Uint8Array {
  const allow = allowed(options);
  return call(() => wasm.open(bytes(secretKey, "secretKey"), bytes(sealed, "sealed"), allow));
}

/** A fresh random 32-byte AEAD key. */
export function generateKey(): Uint8Array {
  return call(() => wasm.generateKey());
}

/** Options of {@link encrypt}. */
export interface EncryptOptions {
  aad?: Uint8Array;
  algorithm?: AeadAlgorithm;
}

/**
 * Authenticated encryption with a random nonce (XChaCha20-Poly1305 by default).
 *
 * With `aes256gcm` the nonce is 96 random bits: encrypt at most about 2^32 messages under one key
 * (NIST SP 800-38D), then rotate it. XChaCha20-Poly1305 has a 192-bit nonce and no practical
 * limit; prefer it for long-lived keys.
 */
export function encrypt(key: Uint8Array, plaintext: Uint8Array, options: EncryptOptions = {}): Uint8Array {
  const { aad, algorithm } = optionsObject(options);
  return call(() =>
    wasm.encrypt(
      bytes(key, "key"),
      bytes(plaintext, "plaintext"),
      optionalBytes(aad, "aad"),
      algorithm ?? "xchacha20poly1305",
    ),
  );
}

/** Options of {@link decrypt}. */
export interface DecryptOptions {
  aad?: Uint8Array;
}

/** Decrypts the output of {@link encrypt}; the algorithm is read from the header. */
export function decrypt(key: Uint8Array, data: Uint8Array, options: DecryptOptions = {}): Uint8Array {
  const { aad } = optionsObject(options);
  return call(() => wasm.decrypt(bytes(key, "key"), bytes(data, "data"), optionalBytes(aad, "aad")));
}

/**
 * Ordered or bounded-reordering AEAD frames for application data channels.
 * This is an application framing helper, not an implementation of DTLS or SFrame.
 * Use a separately derived 256-bit key per direction, stream and negotiation;
 * a key must never be reused with a freshly reset frame counter.
 * The end of a stream is not authenticated: send a final message as a payload if dropped last
 * frames must be noticed.
 */
export const FRAME_OVERHEAD = 54; // counter (8), PQB header (6), nonce (24), tag (16)
export const FRAME_MAX_PAYLOAD = 16 * 1024 * 1024;

export interface FrameOptions {
  /** A non-empty, domain-separated binding to the agreed stream/session. */
  context: Uint8Array;
  maxPayloadBytes?: number;
  /** An ordered transport, or a 128-frame replay window for lossy/reordered media. */
  reception?: "ordered" | "window128";
}

function frameConcat(a: Uint8Array, b: Uint8Array): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(a.length + b.length);
  out.set(a);
  out.set(b, a.length);
  return out;
}

function frameCounter(value: bigint): Uint8Array<ArrayBuffer> {
  if (value < 0n || value > 0xffffffffffffffffn)
    throw new PqboxError("InvalidParams", "frame counter exhausted");
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, value);
  return out;
}

function frameConfig(key: Uint8Array, options: FrameOptions) {
  const secret = new Uint8Array(bytes(key, "key"));
  const binding = bytes(options.context, "context");
  if (secret.length !== 32) throw new PqboxError("InvalidKey", "frame key must be 32 bytes");
  if (binding.length < 1 || binding.length > 1024)
    throw new PqboxError("InvalidParams", "frame context must be 1..1024 bytes");
  if (options.reception !== undefined && options.reception !== "ordered" && options.reception !== "window128")
    throw new PqboxError("InvalidParams", "invalid frame reception mode");
  const limit = intOption(options.maxPayloadBytes, FRAME_MAX_PAYLOAD, FRAME_MAX_PAYLOAD, "frame payload limit");
  if (limit < 1) throw new PqboxError("InvalidParams", "frame payload limit must be positive");
  const label = utf8.encode("pqbox/v1/frame");
  const length = new Uint8Array(4);
  new DataView(length.buffer).setUint32(0, binding.length);
  const context = frameConcat(frameConcat(label, length), binding);
  let closed = false;
  return {
    secret, limit, context,
    checkOpen() { if (closed) throw new PqboxError("InvalidParams", "frame stream is closed"); },
    close() { secret.fill(0); closed = true; },
    aad(counter: Uint8Array) { return frameConcat(context, counter); },
  };
}

/** Seals one payload per call with a fresh random nonce and authenticated sequence. */
export function createFrameSealer(key: Uint8Array, options: FrameOptions) {
  const c = frameConfig(key, options);
  let next = 0n;
  return {
    seal(payload: Uint8Array): Uint8Array<ArrayBuffer> {
      c.checkOpen();
      const plaintext = bytes(payload, "payload");
      if (plaintext.length > c.limit) throw new PqboxError("InvalidLength", "frame payload too large");
      const sequence = frameCounter(next);
      const sealed = encrypt(c.secret, plaintext, { aad: c.aad(sequence), algorithm: "xchacha20poly1305" });
      next++;
      return frameConcat(sequence, sealed);
    },
    close: c.close,
  };
}

/** Opens authenticated frames, rejecting replays and never advancing on failure. */
export function createFrameOpener(key: Uint8Array, options: FrameOptions) {
  const c = frameConfig(key, options);
  const reordered = options.reception === "window128";
  const window = 128n;
  const mask = (1n << window) - 1n;
  let highest = -1n;
  let seen = 0n;
  return {
    open(data: Uint8Array): Uint8Array {
      c.checkOpen();
      const frame = bytes(data, "frame");
      if (frame.length < FRAME_OVERHEAD || frame.length > c.limit + FRAME_OVERHEAD)
        throw new PqboxError("InvalidLength", "invalid frame size");
      const sequence = frame.subarray(0, 8);
      const n = new DataView(sequence.buffer, sequence.byteOffset, 8).getBigUint64(0);
      const delta = highest - n;
      if (reordered
        ? delta >= window || (delta >= 0n && (seen & (1n << delta)) !== 0n)
        : n !== highest + 1n)
        throw new PqboxError("Decrypt", "replayed or out-of-order frame");
      const sealed = frame.subarray(8);
      // Framing v1 is XChaCha only; do not negotiate an algorithm from the wire.
      if (sealed[4] !== 0x31 || sealed[5] !== 0x01)
        throw new PqboxError("Decrypt", "unexpected frame algorithm");
      const plain = decrypt(c.secret, sealed, { aad: c.aad(sequence) });
      if (n > highest) {
        const shift = n - highest;
        seen = (shift >= window ? 0n : (seen << shift) & mask) | 1n;
        highest = n;
      } else seen |= 1n << delta;
      return plain;
    },
    close: c.close,
  };
}

/** Options of {@link hkdfSha256}. */
export interface HkdfOptions {
  salt?: Uint8Array;
  info?: Uint8Array;
  /**
   * Output length in bytes: an integer from 0 to {@link HKDF_MAX_LENGTH} (8160), 32 by default.
   * Anything else throws `PqboxError` (`InvalidParams`) before any memory is allocated.
   */
  length?: number;
}

/** HKDF-SHA-256 (RFC 5869). */
export function hkdfSha256(ikm: Uint8Array, options: HkdfOptions = {}): Uint8Array {
  const { salt, info } = optionsObject(options);
  const length = intOption(options.length, 32, HKDF_MAX_LENGTH, "HKDF output too long");
  return call(() =>
    wasm.hkdfSha256(bytes(ikm, "ikm"), optionalBytes(salt, "salt"), optionalBytes(info, "info"), length),
  );
}

/** HMAC-SHA-256. */
export function hmacSha256(key: Uint8Array, message: Uint8Array): Uint8Array {
  return call(() => wasm.hmacSha256(bytes(key, "key"), bytes(message, "message")));
}

/** Checks an HMAC-SHA-256 tag in constant time. */
export function hmacSha256Verify(key: Uint8Array, message: Uint8Array, tag: Uint8Array): boolean {
  return call(() => wasm.hmacSha256Verify(bytes(key, "key"), bytes(message, "message"), bytes(tag, "tag")));
}

/** SHA-256. */
export function sha256(data: Uint8Array): Uint8Array {
  return call(() => wasm.sha256(bytes(data, "data")));
}

/** SHA3-256. */
export function sha3_256(data: Uint8Array): Uint8Array {
  return call(() => wasm.sha3_256(bytes(data, "data")));
}

/** BLAKE3 (32-byte output). */
export function blake3(data: Uint8Array): Uint8Array {
  return call(() => wasm.blake3(bytes(data, "data")));
}

/** Hashes with a named algorithm (SHA-256 by default). */
export function hash(data: Uint8Array, algorithm: HashAlgorithm = "sha256"): Uint8Array {
  return call(() => wasm.hash(bytes(data, "data"), algorithm));
}

/**
 * Default upper bounds on the Argon2id costs {@link passwordHash} and {@link passwordVerify}
 * accept: 256 MiB (in KiB), 10 passes, 8 lanes. A PHC string's costs come from whoever wrote it,
 * so they are checked before any memory is allocated.
 */
export const PASSWORD_LIMITS = Object.freeze({ maxMCost: 262144, maxTCost: 10, maxPCost: 8 });

const U32_MAX = 0xffffffff;

/** Argon2id costs. Defaults: 64 MiB, 3 passes, 1 lane; at most 256 MiB, 10 passes, 8 lanes. */
export interface PasswordHashOptions {
  /** Memory in KiB. */
  mCost?: number;
  tCost?: number;
  pCost?: number;
}

/** Hashes a password with Argon2id; returns a PHC string. Strings are UTF-8 encoded. */
export function passwordHash(password: string | Uint8Array, options: PasswordHashOptions = {}): string {
  const m = intOption(options.mCost, 65536, U32_MAX, "Argon2 m_cost out of range");
  const t = intOption(options.tCost, 3, U32_MAX, "Argon2 t_cost out of range");
  const p = intOption(options.pCost, 1, U32_MAX, "Argon2 p_cost out of range");
  return call(() => withPassword(password, (pw) => wasm.passwordHash(pw, m, t, p)));
}

/** Shortest salt {@link passwordDeriveKey} accepts, in bytes (the length of {@link passwordGenerateSalt}). */
export const PASSWORD_MIN_SALT_LENGTH = 16;
/** Shortest key {@link passwordDeriveKey} derives, in bytes. */
export const PASSWORD_MIN_KEY_LENGTH = 16;
/** Longest key {@link passwordDeriveKey} derives, in bytes. */
export const PASSWORD_MAX_KEY_LENGTH = 64;

/** A fresh random 16-byte salt for {@link passwordDeriveKey}; store it with the data. */
export function passwordGenerateSalt(): Uint8Array {
  return call(() => wasm.passwordGenerateSalt());
}

/** Options of {@link passwordDeriveKey}. */
export interface PasswordDeriveKeyOptions {
  /** Key length in bytes: an integer from 16 to 64, 32 by default. */
  length?: number;
  /** Memory in KiB, 65536 (64 MiB) by default. */
  mCost?: number;
  /** Passes, 3 by default. */
  tCost?: number;
  /** Lanes, 1 by default. */
  pCost?: number;
  /** Largest memory cost accepted, {@link PASSWORD_LIMITS} by default; raise only for costs from a trusted source. */
  maxMCost?: number;
  /** Largest number of passes accepted. */
  maxTCost?: number;
  /** Largest number of lanes accepted. */
  maxPCost?: number;
}

/**
 * Derives a key from a password and a stored salt with Argon2id (version 0x13, no secret, no
 * associated data): the same inputs always give the same key. Strings are UTF-8 encoded.
 *
 * The salt must be at least 16 bytes ({@link passwordGenerateSalt}); costs default to those of
 * {@link passwordHash} and are checked against the limits before any memory is allocated. Throws
 * `PqboxError` (`InvalidParams`) for anything out of range. Keep keys for different purposes
 * apart with distinct salts, or expand one derived key with {@link hkdfSha256} and one `info`
 * label per purpose.
 */
export function passwordDeriveKey(
  password: string | Uint8Array,
  salt: Uint8Array,
  options: PasswordDeriveKeyOptions = {},
): Uint8Array {
  const length = intOption(options.length, 32, PASSWORD_MAX_KEY_LENGTH, "derived key length out of range");
  const m = intOption(options.mCost, 65536, U32_MAX, "Argon2 m_cost out of range");
  const t = intOption(options.tCost, 3, U32_MAX, "Argon2 t_cost out of range");
  const p = intOption(options.pCost, 1, U32_MAX, "Argon2 p_cost out of range");
  const maxM = intOption(options.maxMCost, PASSWORD_LIMITS.maxMCost, U32_MAX, "Argon2 maxMCost out of range");
  const maxT = intOption(options.maxTCost, PASSWORD_LIMITS.maxTCost, U32_MAX, "Argon2 maxTCost out of range");
  const maxP = intOption(options.maxPCost, PASSWORD_LIMITS.maxPCost, U32_MAX, "Argon2 maxPCost out of range");
  return call(() =>
    withPassword(password, (pw) => wasm.passwordDeriveKey(pw, bytes(salt, "salt"), length, m, t, p, maxM, maxT, maxP)),
  );
}

/**
 * Cost limits of {@link passwordVerify}, {@link PASSWORD_LIMITS} by default. Raise them only for
 * PHC strings from a trusted source: at the limits, one verification uses 256 MiB and about a
 * second of CPU.
 */
export interface PasswordVerifyOptions {
  /** Largest memory cost accepted, in KiB. */
  maxMCost?: number;
  /** Largest number of passes accepted. */
  maxTCost?: number;
  /** Largest number of lanes accepted. */
  maxPCost?: number;
}

/**
 * Checks a password against a PHC string: `false` on mismatch, throws `PqboxError`
 * (`InvalidPasswordHash`) for an invalid string or one whose costs exceed the limits.
 */
export function passwordVerify(
  password: string | Uint8Array,
  phc: string,
  options: PasswordVerifyOptions = {},
): boolean {
  const m = intOption(options.maxMCost, PASSWORD_LIMITS.maxMCost, U32_MAX, "Argon2 maxMCost out of range");
  const t = intOption(options.maxTCost, PASSWORD_LIMITS.maxTCost, U32_MAX, "Argon2 maxTCost out of range");
  const p = intOption(options.maxPCost, PASSWORD_LIMITS.maxPCost, U32_MAX, "Argon2 maxPCost out of range");
  return call(() => withPassword(password, (pw) => wasm.passwordVerify(pw, phc, m, t, p)));
}
