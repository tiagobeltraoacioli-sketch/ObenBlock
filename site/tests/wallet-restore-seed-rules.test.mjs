// G3-RESTORE: one recovery phrase, two seed rules.
//
// The Bloch wallet derives a key from a phrase with an older seed rule
// (v1-pbkdf2-sha256); ObenBlock and GnB tools use the BIP39 rule
// (v2-bip39-sha512). The Genesis-3 carry-over pays the Bloch keys, so a
// holder who kept only the words needs the key of the older rule. These tests
// load the committed wallet core exactly as the page does and check that
//   * it lists the key of each rule and unlocks nothing until a rule is named,
//   * the older rule gives the key the Bloch production wallet core gives,
//   * the page's decision opens an address without asking only when the
//     site's node singles one out, through the calls the wallet already makes.
// node --test site/tests/*.test.mjs
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { loadCore, SEED_RULES, seedRule, candidateActivity, pickRestoreCandidate, inspectRestoreCandidates } from "../wallet/core.js";

const read = (path) => readFileSync(new URL(path, import.meta.url), "utf8");
const wasm = readFileSync(new URL("../wallet/gnb_wallet.wasm", import.meta.url));
const app = read("../wallet/app.js");
const pin = app.match(/^const WASM_SHA256 = "([0-9a-f]{64})";$/m)[1];
globalThis.fetch = async () => new Response(wasm);

// Public BIP39 test phrases (never a real phrase): [words, key hash under
// the older rule, key hash under the BIP39 rule]. The key hash is the 40 hex
// digits after "obb1q": SHA3-256(hybrid public key)[..20].
//
// The older-rule values are what the Bloch production web wallet core shows
// for the phrase: `wallet_from_mnemonic` of bloch_wallet_wasm.wasm, version
// string "bloch-wallet-wasm 0.1.0 · hybrid ML-DSA-65‖Falcon-1024", file
// SHA-256 2f6548cd822d4840e4584b0200467fcb352aaf84a70ea2b3be0e3f099bfa5f49,
// measured 2026-12-22 with scripts/wallet-cross-check.mjs (that file is not
// in this repository). The BIP39 values are what ObenBlock's phrase restore
// gave before it knew two rules (commit 23bb550, core SHA-256
// 0ed88e02ff93c3ee9990ab5f50f6cdd2c3f253c70bcdb73518fe175871c1490a). The
// same table is pinned in crates/gnb-crypto (wallet::audit_2026_10_wallet_fixes::g3_phrases) and
// crates/gnb-wallet-wasm.
const PHRASES = [
  [`${"abandon ".repeat(23)}art`, "d175656701479121291bdd9981ef75fb891e7e27", "40179261384855bb4dea565b72085832165ba176"],
  [`${"legal winner thank year wave sausage worth useful ".repeat(2)}legal winner thank year wave sausage worth title`,
    "0387801fd9905b638b5e4be181e7fef4bcdc6a80", "bd2051f2144ae6d0940adce2b52066133537b937"],
  [`${"abandon ".repeat(11)}about`, "dbbbc4513159aefeaabb9571ffff26a1d0bf79c7", "98a2bb01e49382d5a50a93371279b5299476ff32"],
];
const keyHash = (address) => address.slice(5, 45);

test("the page's seed rules are the core library's, in its order", () => {
  const rust = read("../../crates/gnb-crypto/src/wallet/seed.rs");
  const order = rust.match(/pub const ALL: \[SeedVersion; 2\] = \[SeedVersion::(\w+), SeedVersion::(\w+)\];/);
  assert.ok(order, "SeedVersion::ALL not found in seed.rs");
  const nameOf = (variant) => rust.match(new RegExp(`SeedVersion::${variant} => "([a-z0-9-]+)",`))?.[1];
  assert.deepEqual(SEED_RULES.map((r) => r.name), [nameOf(order[1]), nameOf(order[2])]);
  assert.deepEqual(SEED_RULES.map((r) => r.name), ["v2-bip39-sha512", "v1-pbkdf2-sha256"]);
  assert.equal(seedRule("v1").name, "v1-pbkdf2-sha256");
  assert.equal(seedRule("v2-bip39-sha512").short, "v2");
  for (const bad of [undefined, null, "", "v3", "V1", 1, {}]) assert.throws(() => seedRule(bad), /seed rule/);
  assert.match(SEED_RULES[1].title, /Older rule/);
  assert.match(SEED_RULES[1].madeBy, /Bloch wallet/);
});

test("the core lists the key of each rule and unlocks nothing until a rule is named", async () => {
  const core = await loadCore("/wallet/gnb_wallet.wasm", pin);
  for (const [words, v1, v2] of PHRASES) {
    core.wipe();
    const candidates = core.restoreCandidates(words);
    assert.deepEqual(candidates.map((c) => c.seed_version), ["v2-bip39-sha512", "v1-pbkdf2-sha256"]);
    assert.deepEqual(candidates.map((c) => keyHash(c.address)), [v2, v1], words);
    for (const c of candidates) {
      assert.match(c.address, /^obb1q[0-9a-f]{48}$/);
      assert.equal(c.public_key.length, 7498, "a hybrid ML-DSA-65 + Falcon-1024 public key");
      assert.deepEqual(Object.keys(c).sort(), ["address", "public_key", "seed_version"], "public data only");
    }
    assert.throws(() => core.address(), "listing candidates opens no session");

    // No rule, no key: in this file and in the core.
    assert.throws(() => core.restore(words), /seed rule/);
    assert.throws(() => core.restore(words, "v3"), /seed rule/);
    assert.throws(() => core.address(), "a refused restore opens no session");

    for (const [name, hash, index] of [["v1", v1, 1], ["v1-pbkdf2-sha256", v1, 1], ["v2", v2, 0], ["v2-bip39-sha512", v2, 0]]) {
      core.wipe();
      const r = core.restore(words, name);
      assert.equal(keyHash(r.address), hash, `${name}: ${words}`);
      assert.equal(r.address, candidates[index].address);
      assert.equal(r.seed_version, candidates[index].seed_version);
      assert.equal(core.address(), r.address);
    }
  }
  core.wipe();
});

test("a key restored under the older rule exports a keystore that opens to the same address", async () => {
  const core = await loadCore("/wallet/gnb_wallet.wasm", pin);
  const [words, v1] = PHRASES[2];
  const restored = core.restore(words, "v1");
  const keystore = core.exportKeystore("Correct-Horse-9-battery");
  // The keystore records the key's gnb1q form, as every ObenBlock keystore
  // does; the Bloch form of the same key is bloch1q + the same 48 digits.
  assert.ok(keystore.includes(`gnb1q${restored.address.slice(5)}`));
  core.wipe();
  assert.equal(keyHash(core.open(keystore, "Correct-Horse-9-battery").address), v1);
  assert.equal(core.normalize(`bloch1q${restored.address.slice(5)}`), restored.address);
  core.wipe();
});

// ── the page's decision ─────────────────────────────────────────────────────
// A fake of the page's api(method, params): `book` maps an address to
// { balance, history, carryover } or to an Error for a failing lookup.
function fakeApi(book, calls = []) {
  return async (method, params = []) => {
    calls.push([method, params]);
    const address = method.startsWith("carryover/") ? method.slice("carryover/".length) : params[0];
    const row = book[address];
    if (row instanceof Error) throw row;
    if (!row) throw new Error("unknown address in the fake");
    // `rawBalance` / `rawHistory`, when present (null included), are the
    // node's answer as is: the malformed-answer cases.
    if (method === "getbalance") return "rawBalance" in row ? row.rawBalance : { satoshis: String(row.balance ?? 0) };
    if (method === "getaddresshistory") return "rawHistory" in row ? row.rawHistory : { items: Array.from({ length: row.history ?? 0 }, () => ({})) };
    if (method.startsWith("carryover/")) {
      if (row.carryover === "unavailable") throw new Error("HTTP 404");
      return row.carryover ? { address, in_carryover: true, amount: String(row.carryover), utxos: 1 } : { address, in_carryover: false };
    }
    throw new Error(`the wallet must not call ${method}`);
  };
}
const A = "obb1q" + "1".repeat(48), B = "obb1q" + "2".repeat(48);
const CANDIDATES = [
  { seed_version: "v2-bip39-sha512", address: A, public_key: "00" },
  { seed_version: "v1-pbkdf2-sha256", address: B, public_key: "01" },
];

test("an address is opened without asking only when the node singles it out", async () => {
  const cases = [
    // [book, expected index, expected reason]
    [{ [A]: {}, [B]: { balance: 5 } }, 1, "one"],
    [{ [A]: {}, [B]: { history: 3 } }, 1, "one"],
    [{ [A]: {}, [B]: { carryover: 700 } }, 1, "one"],
    [{ [A]: { balance: 1 }, [B]: {} }, 0, "one"],
    [{ [A]: { balance: 1 }, [B]: { history: 2 } }, null, "both"],
    [{ [A]: {}, [B]: {} }, null, "none"],
    // A failed lookup decides nothing, even when the other address is active:
    // an address that could not be checked is not an empty address.
    [{ [A]: new Error("HTTP 503"), [B]: { balance: 5 } }, null, "unknown"],
    [{ [A]: { balance: 5 }, [B]: new Error("rate limit exceeded") }, null, "unknown"],
    [{ [A]: new Error("x"), [B]: new Error("y") }, null, "unknown"],
    // Malformed answers are failed lookups.
    [{ [A]: { rawBalance: { satoshis: "-1" } }, [B]: { balance: 5 } }, null, "unknown"],
    [{ [A]: { rawBalance: { satoshis: 1.5 } }, [B]: { balance: 5 } }, null, "unknown"],
    [{ [A]: { rawHistory: { items: "none" } }, [B]: { balance: 5 } }, null, "unknown"],
    [{ [A]: { rawHistory: null }, [B]: { balance: 5 } }, null, "unknown"],
    // The carry-over table is optional on an origin: without it the balance
    // and the history still decide.
    [{ [A]: { carryover: "unavailable" }, [B]: { balance: 5, carryover: "unavailable" } }, 1, "one"],
    [{ [A]: { carryover: "unavailable" }, [B]: { carryover: "unavailable" } }, null, "none"],
  ];
  for (const [book, index, reason] of cases) {
    const got = await inspectRestoreCandidates(CANDIDATES, fakeApi(book));
    assert.deepEqual([got.index, got.reason], [index, reason], JSON.stringify(book, (k, v) => (v instanceof Error ? `Error(${v.message})` : v)));
    assert.deepEqual(got.candidates.map((c) => [c.address, c.rule.name]), [[A, "v2-bip39-sha512"], [B, "v1-pbkdf2-sha256"]]);
  }
});

test("the lookups are the calls the wallet already makes, and nothing else", async () => {
  const calls = [];
  const got = await candidateActivity(fakeApi({ [B]: { balance: 250000000, history: 2, carryover: 250000000 } }, calls), B);
  assert.deepEqual(got, { address: B, known: true, balance: 250000000n, history: 2, carryover: 250000000n, active: true, error: null });
  assert.deepEqual(calls.sort((x, y) => x[0].localeCompare(y[0])), [
    [`carryover/${B}`, []], ["getaddresshistory", [B, 25, 0]], ["getbalance", [B]],
  ]);
  // The page's own calls, unchanged: the restore adds no endpoint.
  assert.match(app, /api\("getbalance", \[address\]\)/);
  assert.match(app, /api\("getaddresshistory", \[state\.address, 25, 0\]\)/);
  assert.match(app, /api\(`carryover\/\$\{state\.address\}`\)/);

  const failed = await candidateActivity(fakeApi({ [A]: new Error("HTTP 502") }), A);
  assert.deepEqual([failed.known, failed.active, failed.balance, failed.error], [false, false, null, "HTTP 502"]);
});

test("a chain mismatch is not a failed lookup: it stops the restore", async () => {
  class Mismatch extends Error {}
  const api = async () => { throw new Mismatch("The answer comes from another chain."); };
  await assert.rejects(inspectRestoreCandidates(CANDIDATES, api, (e) => e instanceof Mismatch), Mismatch);
  // Without the page's fatal check the same error is only an unknown lookup.
  assert.equal((await inspectRestoreCandidates(CANDIDATES, api)).reason, "unknown");
  // A mismatch seen by the optional carry-over call stops it too.
  const late = async (method) => {
    if (method === "getbalance") return { satoshis: "0" };
    if (method === "getaddresshistory") return { items: [] };
    throw new Mismatch("late");
  };
  await assert.rejects(candidateActivity(late, A, (e) => e instanceof Mismatch), Mismatch);
});

test("pickRestoreCandidate needs one activity per candidate", () => {
  const known = (active) => ({ known: true, active });
  assert.throws(() => pickRestoreCandidate([known(true)]), /one activity per restore candidate/);
  assert.throws(() => pickRestoreCandidate(null), /one activity per restore candidate/);
  assert.deepEqual(pickRestoreCandidate([known(false), known(true)]), { index: 1, reason: "one" });
  assert.deepEqual(pickRestoreCandidate([known(true), null]), { index: null, reason: "unknown" });
  // `active` and `known` must be exactly true.
  assert.deepEqual(pickRestoreCandidate([{ known: 1, active: true }, known(false)]), { index: null, reason: "unknown" });
  assert.deepEqual(pickRestoreCandidate([{ known: true, active: 1 }, known(false)]), { index: null, reason: "none" });
});

test("a Genesis-3 holder with only the words reaches the carried-over address", async () => {
  // The phrase was made in the Bloch wallet: the carry-over pays the key of
  // the older rule. The site's node knows that address and not the other.
  const core = await loadCore("/wallet/gnb_wallet.wasm", pin);
  const [words, v1] = PHRASES[0];
  const candidates = core.restoreCandidates(words);
  const holder = candidates.find((c) => keyHash(c.address) === v1);
  const inspected = await inspectRestoreCandidates(candidates, fakeApi({
    [candidates[0].address]: {}, [holder.address]: { balance: 1250000000, carryover: 1250000000 },
  }));
  assert.equal(inspected.reason, "one");
  const chosen = inspected.candidates[inspected.index];
  assert.equal(chosen.rule.name, "v1-pbkdf2-sha256");
  const restored = core.restore(words, chosen.seed_version);
  assert.equal(restored.address, holder.address);
  assert.equal(keyHash(core.address()), v1);
  core.wipe();
});

test("the page says which rule a Bloch phrase uses and never restores without a rule", () => {
  assert.match(app, /A phrase from the Bloch wallet uses the older rule/);
  assert.match(app, /It never picks a rule on its own/);
  // Every restore call in the page names the candidate's rule.
  const calls = [...app.matchAll(/\.restore\(([^)]*)\)/g)].map((m) => m[1]);
  assert.deepEqual(calls, ["words, candidate.seed_version"]);
  assert.match(app, /inspectRestoreCandidates\(c\.restoreCandidates\(words\), api, \(\) => Boolean\(session\.broken\)\)/);
  // The address the core unlocked must be the candidate that was shown.
  assert.match(app, /r\.address !== candidate\.address \|\| r\.seed_version !== candidate\.seed_version/);
});
