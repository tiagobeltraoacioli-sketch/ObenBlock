#!/usr/bin/env node
// Cross-check of the ObenBlock wallet core against the Bloch wallet core.
//
// The Bloch Genesis-3 carry-over pays, on ObenBlock, the keys Bloch holders
// already have. This script proves, with both real binaries, that a holder
// reaches the same key here:
//
//   1. Recovery phrase. The Bloch wallet derives a key from a phrase with an
//      older seed rule (v1-pbkdf2-sha256); ObenBlock and GnB tools use the
//      BIP39 rule (v2-bip39-sha512). For three PUBLIC BIP39 test phrases the
//      ObenBlock core must list, under the older rule, exactly the key the
//      Bloch core gives (same key hash, same public key bytes: both halves,
//      ML-DSA-65 and Falcon-1024), and under the BIP39 rule the key
//      ObenBlock always restored. The values are also compared with the
//      known answers pinned in the tests (crates/gnb-crypto wallet::audit_2026_10_wallet_fixes,
//      crates/gnb-wallet-wasm, site/tests/wallet-restore-seed-rules.test.mjs).
//
//   2. JSON keystore (optional). A keystore written by a Bloch tool must open
//      in the ObenBlock core, with the same password, to the same key.
//
// usage:
//   node scripts/wallet-cross-check.mjs <bloch_wallet_wasm.wasm> <gnb_wallet.wasm>
//        [--keystore <file.json> --password-env <NAME>]...
//
//   <bloch_wallet_wasm.wasm>  the Bloch web wallet core (bw_alloc / bw_call /
//                             bw_free). It comes from a private repository and
//                             is NOT part of this one: pass its path.
//   <gnb_wallet.wasm>         the ObenBlock wallet core, e.g.
//                             site/wallet/gnb_wallet.wasm.
//   --keystore / --password-env
//                             a keystore file and the NAME of the environment
//                             variable that holds its password (the password
//                             is never an argument: arguments show in `ps`).
//
// Use this script with TEST material only: the phrases are built in (public
// BIP39 test vectors; there is no way to pass a phrase), and a keystore given
// to it must be a test fixture whose password is published. It prints
// addresses and public keys, never a secret key or a password.
//
// Exit code 0: every check passed. 1: a check failed. 2: bad arguments.
import { readFileSync } from "node:fs";
import { createHash, webcrypto as crypto } from "node:crypto";

const enc = new TextEncoder(), dec = new TextDecoder();
const sha256 = (bytes) => createHash("sha256").update(bytes).digest("hex");

// ── arguments ────────────────────────────────────────────────────────────────
function usage(message) {
  if (message) console.error(`error: ${message}`);
  console.error("usage: node scripts/wallet-cross-check.mjs <bloch_wallet_wasm.wasm> <gnb_wallet.wasm> [--keystore <file.json> --password-env <NAME>]...");
  process.exit(2);
}
const argv = process.argv.slice(2);
const paths = [], keystores = [];
for (let i = 0; i < argv.length; i++) {
  const a = argv[i];
  if (a === "--keystore") {
    if (argv[i + 2] !== "--password-env" || !argv[i + 1] || !argv[i + 3]) usage("--keystore <file.json> must be followed by --password-env <NAME>");
    keystores.push({ path: argv[i + 1], env: argv[i + 3] });
    i += 3;
  } else if (a.startsWith("--")) usage(`unknown option ${a}`);
  else paths.push(a);
}
if (paths.length !== 2) usage("give the Bloch core and the ObenBlock core");
for (const k of keystores) if (typeof process.env[k.env] !== "string") usage(`environment variable ${k.env} is not set`);
const [blochPath, obbPath] = paths;

// ── the two cores ────────────────────────────────────────────────────────────
function wasi(getMemory) {
  const view = () => new DataView(getMemory().buffer);
  const u8 = () => new Uint8Array(getMemory().buffer);
  return {
    wasi_snapshot_preview1: {
      random_get(ptr, len) {
        const buf = u8().subarray(ptr, ptr + len);
        for (let off = 0; off < len; off += 65536) crypto.getRandomValues(buf.subarray(off, Math.min(len, off + 65536)));
        return 0;
      },
      environ_sizes_get(count, size) { view().setUint32(count, 0, true); view().setUint32(size, 0, true); return 0; },
      environ_get() { return 0; },
      clock_time_get(_id, _precision, out) { view().setBigUint64(out, BigInt(Date.now()) * 1000000n, true); return 0; },
      fd_write(_fd, iovs, n, written) {
        let total = 0;
        for (let i = 0; i < n; i++) total += view().getUint32(iovs + i * 8 + 4, true);
        view().setUint32(written, total, true);
        return 0;
      },
      proc_exit(code) { throw new Error(`the core exited with code ${code}`); },
    },
  };
}

/** The Bloch core: call(method, args) -> the parsed answer (throws on error). */
async function loadBloch(bytes) {
  let memory = null;
  const { instance } = await WebAssembly.instantiate(bytes, wasi(() => memory));
  const ex = instance.exports; memory = ex.memory;
  return (method, args = {}) => {
    const mb = enc.encode(method), ab = enc.encode(JSON.stringify(args));
    const mp = ex.bw_alloc(mb.length); new Uint8Array(memory.buffer, mp, mb.length).set(mb);
    const ap = ex.bw_alloc(ab.length); new Uint8Array(memory.buffer, ap, ab.length).set(ab);
    const rp = ex.bw_call(mp, mb.length, ap, ab.length);
    const dv = new DataView(memory.buffer);
    const ok = dv.getUint8(rp), len = dv.getUint32(rp + 1, true);
    const payload = dec.decode(new Uint8Array(memory.buffer, rp + 5, len));
    ex.bw_free(rp, 5 + len); ex.bw_free(mp, mb.length); ex.bw_free(ap, ab.length);
    if (!ok) throw new Error(payload);
    return JSON.parse(payload);
  };
}

/** The ObenBlock core: call(request) -> the `ok` value (throws on error). */
async function loadObenBlock(bytes) {
  let memory = null;
  const { instance } = await WebAssembly.instantiate(bytes, wasi(() => memory));
  const ex = instance.exports; memory = ex.memory;
  return (request) => {
    const input = enc.encode(JSON.stringify(request));
    const p = ex.gnb_alloc(input.length);
    new Uint8Array(memory.buffer).set(input, p);
    const packed = BigInt.asUintN(64, ex.gnb_call(p, input.length));
    ex.gnb_free(p, input.length);
    const outPtr = Number(packed >> 32n), outLen = Number(packed & 0xffffffffn);
    const out = JSON.parse(dec.decode(new Uint8Array(memory.buffer).slice(outPtr, outPtr + outLen)));
    ex.gnb_free(outPtr, outLen);
    if (out.error) throw new Error(out.error);
    return out.ok;
  };
}

// ── known answers ────────────────────────────────────────────────────────────
// PUBLIC BIP39 test phrases: [label, words, key hash under the older rule
// (the Bloch core), key hash under the BIP39 rule]. Pinned in the tests named
// above; measured 2026-12-22 against the Bloch production web wallet core,
// version string "bloch-wallet-wasm 0.1.0 · hybrid ML-DSA-65‖Falcon-1024",
// file SHA-256 2f6548cd822d4840e4584b0200467fcb352aaf84a70ea2b3be0e3f099bfa5f49.
const PHRASES = [
  ["24 words: abandon x23, art", `${"abandon ".repeat(23)}art`,
    "d175656701479121291bdd9981ef75fb891e7e27", "40179261384855bb4dea565b72085832165ba176"],
  ["24 words: legal winner ... title", `${"legal winner thank year wave sausage worth useful ".repeat(2)}legal winner thank year wave sausage worth title`,
    "0387801fd9905b638b5e4be181e7fef4bcdc6a80", "bd2051f2144ae6d0940adce2b52066133537b937"],
  ["12 words: abandon x11, about", `${"abandon ".repeat(11)}about`,
    "dbbbc4513159aefeaabb9571ffff26a1d0bf79c7", "98a2bb01e49382d5a50a93371279b5299476ff32"],
];
const OLDER = "v1-pbkdf2-sha256", BIP39 = "v2-bip39-sha512";

/** The 40 hex digits of the key hash an address carries (any prefix). */
const keyHash = (address) => (String(address).match(/^[a-z]+1q([0-9a-f]{40})[0-9a-f]{8}$/) || [])[1] || null;
/** SHA3-256(public key)[..20]: the key hash, computed here from the bytes. */
const hashOfKey = (publicKeyHex) => createHash("sha3-256").update(Buffer.from(publicKeyHex, "hex")).digest("hex").slice(0, 40);

let failures = 0;
function check(ok, text) {
  console.log(`    ${ok ? "ok  " : "FAIL"}  ${text}`);
  if (!ok) failures += 1;
}

// ── run ──────────────────────────────────────────────────────────────────────
const blochBytes = readFileSync(blochPath), obbBytes = readFileSync(obbPath);
const bloch = await loadBloch(blochBytes), obb = await loadObenBlock(obbBytes);
console.log("Bloch wallet core");
console.log(`  file SHA-256  ${sha256(blochBytes)}`);
console.log(`  version       ${JSON.stringify(bloch("core_version"))}`);
console.log("ObenBlock wallet core");
console.log(`  file SHA-256  ${sha256(obbBytes)}`);
console.log(`  chain         ${JSON.stringify(obb({ op: "chain", network: "mainnet" }))}`);

console.log("\n1. Recovery phrases (public BIP39 test vectors)");
for (const [label, words, pinnedOlder, pinnedBip39] of PHRASES) {
  console.log(`\n  ${label}`);
  const b = bloch("wallet_from_mnemonic", { mnemonic: words, testnet: false });
  const blochKey = String(b.public_key_hex ?? b.keys?.[0]?.public_key_hex ?? "");
  const blochAddress = String(b.address ?? b.keys?.[0]?.address ?? "");
  const candidates = obb({ op: "restore_candidates", words }).candidates;
  const byRule = Object.fromEntries(candidates.map((c) => [c.seed_version, c]));
  console.log(`    Bloch core            ${blochAddress}`);
  for (const c of candidates) console.log(`    ObenBlock ${c.seed_version.padEnd(17)} ${c.address}`);
  check(candidates.length === 2 && candidates[0].seed_version === BIP39 && candidates[1].seed_version === OLDER,
    "the ObenBlock core lists one candidate per seed rule, the BIP39 rule first");
  check(keyHash(blochAddress) === pinnedOlder, `the Bloch core gives the pinned key hash ${pinnedOlder}`);
  check(hashOfKey(blochKey) === keyHash(blochAddress), "the Bloch address is the hash of the Bloch public key");
  check(keyHash(byRule[OLDER]?.address) === keyHash(blochAddress), "older rule: same key hash as the Bloch core");
  check(byRule[OLDER]?.public_key === blochKey && blochKey.length === 7498, "older rule: same public key bytes (ML-DSA-65 and Falcon-1024 halves)");
  check(keyHash(byRule[BIP39]?.address) === pinnedBip39, `BIP39 rule: the pinned key hash ${pinnedBip39}`);
  check(keyHash(byRule[BIP39]?.address) !== keyHash(blochAddress), "BIP39 rule: a different key (the reason a rule is never assumed)");
  let refused = false;
  try { obb({ op: "restore", words }); } catch { refused = true; }
  check(refused, "restore without a seed rule is refused");
  const unlocked = obb({ op: "restore", words, seed_version: "v1" });
  check(unlocked.address === byRule[OLDER]?.address && obb({ op: "address" }).address === unlocked.address,
    "restore under v1 unlocks the address of the Bloch key");
  obb({ op: "wipe" });
}

if (keystores.length > 0) console.log("\n2. JSON keystores (test fixtures)");
for (const { path, env } of keystores) {
  const bytes = readFileSync(path), json = bytes.toString("utf8"), password = process.env[env];
  console.log(`\n  ${path}`);
  console.log(`    file SHA-256          ${sha256(bytes)}`);
  let blochAddress = "", blochKey = "", opened = null;
  try {
    // Only the address and the public key are read from the answer.
    const key = bloch("import_simple_wallet", { json, password }).keys?.[0] ?? {};
    blochAddress = String(key.address ?? ""); blochKey = String(key.public_key_hex ?? "");
    console.log(`    Bloch core            ${blochAddress}`);
  } catch (e) { check(false, `the Bloch core opens the file (${String(e.message).slice(0, 160)})`); }
  try {
    opened = obb({ op: "open", json, password, network: "mainnet" });
    console.log(`    ObenBlock core        ${opened.address}`);
  } catch (e) { check(false, `the ObenBlock core opens the file (${String(e.message).slice(0, 160)})`); }
  if (blochAddress && opened) {
    check(/^obb1q[0-9a-f]{48}$/.test(opened.address), "the ObenBlock core shows an obb1q address");
    check(keyHash(opened.address) === keyHash(blochAddress), `same key hash in both cores (${keyHash(blochAddress)})`);
    check(opened.public_key === blochKey, "same public key bytes in both cores");
    check(hashOfKey(opened.public_key) === keyHash(opened.address), "the address is the hash of the opened public key");
    let wrong = false;
    try { obb({ op: "open", json, password: `${password}x`, network: "mainnet" }); } catch { wrong = true; }
    check(wrong, "a wrong password is refused");
  }
  obb({ op: "wipe" });
}

console.log(`\nRESULT: ${failures === 0 ? "PASS" : `FAIL (${failures} check(s) failed)`}`);
process.exit(failures === 0 ? 0 : 1);
