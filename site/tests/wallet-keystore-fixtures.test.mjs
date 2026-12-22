// G3-RESTORE: the committed web wallet core opens every single-key wallet
// file version the command-line tools open, as the same key.
//
// The files are crates/gnb-crypto/tests/vectors/keystore-fixtures (see
// KEYSTORE-FIXTURES.md there): TEST KEYS with published passwords. The first
// one is a keystore the Bloch command-line wallet wrote, unchanged byte for
// byte; a holder of the Genesis-3 carry-over opens such a file with its
// password and sees the obb1q form of the same key.
// node --test site/tests/*.test.mjs
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { loadCore } from "../wallet/core.js";

const wasm = readFileSync(new URL("../wallet/gnb_wallet.wasm", import.meta.url));
const pin = readFileSync(new URL("../wallet/app.js", import.meta.url), "utf8").match(/^const WASM_SHA256 = "([0-9a-f]{64})";$/m)[1];
globalThis.fetch = async () => new Response(wasm);

const FIXTURES = new URL("../../crates/gnb-crypto/tests/vectors/keystore-fixtures/", import.meta.url);
const OWN_PASSWORD = "Correct-Horse-9-battery";
// [file, password, key hash (the 40 hex digits after obb1q), public key bytes, SHA-256 of the file]
const GOOD = [
  ["bloch-cli-keystore-v2.json", "Testpassword1!", "4c2c19d8ea9945bc1c9799a9ea958df76a3e45a6", 3749,
    "f5684cc1a13491a9f6b1931f8b3d053dcee828b3250469bc706166a4f6f2af52"],
  ["keystore-v2-pre-envelope.json", OWN_PASSWORD, "a6697d0a50b32bc5a69236d060952af33acbba72", 3745,
    "4a6801d210850b049747fb2370d891e3907e620b04a737e78c155132421bbd5c"],
  ["keystore-v3.json", OWN_PASSWORD, "dbbbc4513159aefeaabb9571ffff26a1d0bf79c7", 3749,
    "824b684907ab867ceaec5688094cecfc2c908144fb3314f6618cbcb37e71f2b7"],
  ["keyfile-v1.json", OWN_PASSWORD, "98a2bb01e49382d5a50a93371279b5299476ff32", 3749,
    "e8db3b349e5a75bec59b4d2b05f2b2ff51af64fed2423df82aacad3ca4d17cfd"],
];

const readFixture = (name, sha256) => {
  const bytes = readFileSync(new URL(name, FIXTURES));
  assert.equal(createHash("sha256").update(bytes).digest("hex"), sha256, `${name}: fixture changed`);
  return bytes.toString("utf8");
};

test("the fixture table names what KEYSTORE-FIXTURES.md documents", () => {
  const doc = readFileSync(new URL("KEYSTORE-FIXTURES.md", FIXTURES), "utf8");
  for (const [name, password, keyHash, , sha256] of GOOD) {
    assert.ok(doc.includes(`${sha256}  ${name}`), `${name}: SHA-256 in the document`);
    const row = doc.split("\n").find((line) => line.startsWith(`| \`${name}\``));
    assert.ok(row, `${name}: row in the document`);
    assert.ok(row.includes(`\`${password}\``) && row.includes(`\`${keyHash}\``), `${name}: password and key hash in its row`);
  }
  assert.match(doc, /TEST KEYS ONLY/);
});

test("the web wallet core opens every single-key wallet file version as its key", async () => {
  const core = await loadCore("/wallet/gnb_wallet.wasm", pin);
  for (const [name, password, keyHash, publicKeyBytes, sha256] of GOOD) {
    const json = readFixture(name, sha256);
    core.wipe();
    // A wrong password and the other network are refused; nothing unlocks.
    assert.throws(() => core.open(json, `${password}x`), /could not open the wallet/, name);
    assert.throws(() => core.open(json, password, "regtest"), /could not open the wallet|not a regtest wallet/, name);
    assert.throws(() => core.address(), /locked/, name);

    const opened = core.open(json, password);
    assert.match(opened.address, /^obb1q[0-9a-f]{48}$/, name);
    assert.equal(opened.address.slice(5, 45), keyHash, name);
    assert.equal(opened.public_key.length, publicKeyBytes * 2, name);
    assert.equal(core.address(), opened.address, name);

    // The backup the page offers is a keystore v3 of the same key.
    const keystore = core.exportKeystore("Another-Horse-7-staple");
    assert.equal(JSON.parse(keystore).version, 3, name);
    core.wipe();
    const again = core.open(keystore, "Another-Horse-7-staple");
    assert.equal(again.address, opened.address, name);
    assert.equal(again.public_key, opened.public_key, name);
    core.wipe();
  }
});

test("the Bloch-made keystore shows the obb1q form of the address it records", async () => {
  const [name, password, keyHash, , sha256] = GOOD[0];
  const json = readFixture(name, sha256);
  const recorded = JSON.parse(json);
  assert.equal(recorded.version, 2);
  assert.equal(recorded.description, "Bloch-SIS Protocol ML-DSA-65 Keystore v2");
  assert.match(recorded.address, /^bloch1q[0-9a-f]{48}$/);
  const core = await loadCore("/wallet/gnb_wallet.wasm", pin);
  const opened = core.open(json, password);
  // Same key hash and checksum; only the prefix differs.
  assert.equal(opened.address, `obb1q${recorded.address.slice("bloch1q".length)}`);
  assert.equal(opened.address.slice(5, 45), keyHash);
  // Both forms name the same key to the core.
  assert.equal(core.classify(recorded.address).address, opened.address);
  core.wipe();
});
