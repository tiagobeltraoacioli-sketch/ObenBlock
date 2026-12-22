// The supply the site and the explorer state is the consensus one (owner
// decision, 2026-12-22): 18% Bloch carry-over, 10% founder (locked on one
// key), 72% mined, and no other allocation. The constants are read from the
// Rust sources, so a change of the ledger that leaves a page behind fails
// here.
// node --test site/tests/*.test.mjs
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import * as V from "../assets/explorer-views.js";

const repo = (p) => readFileSync(new URL(`../../${p}`, import.meta.url), "utf8");
const tokenomics = repo("crates/gnb-crypto/src/core/tokenomics.rs");
const carryover = repo("crates/gnb-crypto/src/core/carryover.rs");
const SAT = 100000000n;

// `pub const NAME: u64 = <a> [* SAT_PER_GNB];` as a BigInt of base units.
function rustConst(src, name) {
  const m = src.match(new RegExp(`^pub const ${name}: u(?:32|64) = ([0-9_]+)( \\* SAT_PER_GNB)?;$`, "m"));
  assert.ok(m, `${name} not found`);
  return BigInt(m[1].replaceAll("_", "")) * (m[2] ? SAT : 1n);
}

const CAP = rustConst(tokenomics, "MAX_SUPPLY_SAT");
const CARRY_ALLOCATION = rustConst(tokenomics, "CARRYOVER_ALLOCATION_SAT");
const FOUNDER = rustConst(tokenomics, "FOUNDER_ALLOCATION_SAT");
const MINING = rustConst(tokenomics, "MINING_ALLOCATION_SAT");
const CARRY_CONVERTED = rustConst(carryover, "CARRYOVER_CONVERTED_TOTAL_SAT");

test("the consensus split is 18% carry-over, 10% founder, 72% mined: exactly 1,000,000 OBB", () => {
  assert.equal(rustConst(tokenomics, "SAT_PER_GNB"), SAT);
  assert.deepEqual([CARRY_ALLOCATION, FOUNDER, MINING], [180000n * SAT, 100000n * SAT, 720000n * SAT]);
  assert.equal(CARRY_ALLOCATION + FOUNDER + MINING, 1000000n * SAT);
  assert.equal(CAP, 100000000000000n);
  assert.doesNotMatch(tokenomics, /TEAM_ALLOCATION/, "there is no team allocation");
});

test("the explorer's supply constants are the consensus constants", () => {
  assert.equal(V.SAT, SAT);
  assert.equal(V.CAP, CAP);
  assert.equal(V.CARRY, CARRY_CONVERTED);
  assert.equal(V.CARRY, 17999999835393n);
  assert.equal(V.LOCK_TOTAL, FOUNDER);
  assert.equal(V.LOCK_N, Number(rustConst(tokenomics, "VESTING_TRANCHES")));
  // BLOCKS_PER_YEAR = 365 * 2,880; the cliff is one year, a tranche a month.
  assert.match(tokenomics, /^pub const BLOCKS_PER_YEAR: u64 = 365 \* 2_880;$/m);
  assert.match(tokenomics, /^pub const VESTING_CLIFF_BLOCKS: u64 = BLOCKS_PER_YEAR;$/m);
  assert.match(tokenomics, /^pub const VESTING_TRANCHE_BLOCKS: u64 = BLOCKS_PER_YEAR \/ 12;$/m);
  assert.equal(V.LOCK_CLIFF, 365 * 2880);
  assert.equal(V.LOCK_STEP, (365 * 2880) / 12);
  assert.equal(V.LOCK_EACH, undefined, "one locked allocation, not two of the same size");
});

test("the explorer unlocks the founder allocation, and only it, tranche by tranche", () => {
  const tranche = 277777777777n;
  for (const h of [-1, 0, 1, 1051200, 1138799]) assert.equal(V.unlockedSat(h), 0n, `height ${h}`);
  assert.equal(V.unlockedSat(1138800), tranche);
  assert.equal(V.unlockedSat(1138800 + 87599), tranche);
  assert.equal(V.unlockedSat(1138800 + 87600), 2n * tranche);
  assert.equal(V.unlockedSat(4204799), 35n * tranche);
  // The last tranche carries the remainder: the whole allocation, exactly.
  assert.equal(V.unlockedSat(4204800), 10000000000000n);
  assert.equal(V.unlockedSat(4204800), FOUNDER);
  assert.equal(V.unlockedSat(50000000), FOUNDER);
  // What can ever circulate stays under the cap.
  assert.ok(V.CARRY + V.unlockedSat(50000000) + MINING <= V.CAP);
});

test("the explorer names no team allocation", () => {
  const views = repo("site/assets/explorer-views.js");
  assert.doesNotMatch(views, /team/i);
  assert.match(views, /founder locked/);
});

for (const [page, path] of [["the site", "site/index.html"], ["the brand preview", "brand/obenblock/obenblock-preview.html"]]) {
  test(`${page} states the three allocations and nothing of the former split`, () => {
    const html = repo(path);
    const css = path.startsWith("site/") ? repo("site/assets/obenblock.css") : html;
    assert.match(html, /aria-label="Allocation: 72% mining, 18% Bloch carry-over and 10% founder"/);
    const cards = [...html.matchAll(/<article class="allocation"[^>]*>.*?<\/article>/g)].map((m) => m[0]);
    assert.equal(cards.length, 3, "three allocation cards");
    const card = (label) => cards.find((c) => c.includes(`</i> ${label}</p>`)) ?? assert.fail(`no ${label} card`);
    assert.match(card("MINING"), /<strong>72<span[^>]*>%<\/span><\/strong><span class="amount">720,000 OBB<\/span>/);
    assert.match(card("BLOCH CARRY-OVER"), /<strong>18<span[^>]*>%<\/span><\/strong><span class="amount">180,000 OBB<\/span>/);
    assert.match(card("FOUNDER"), /<strong>10<span[^>]*>%<\/span><\/strong><span class="amount">100,000 OBB<\/span>/);
    assert.match(card("FOUNDER"), /Locked by consensus on one key/);
    // The amounts on the cards are the consensus allocations.
    const amounts = cards.map((c) => BigInt(c.match(/class="amount">([0-9,]+) OBB/)[1].replaceAll(",", "")) * SAT);
    assert.deepEqual(amounts, [MINING, CARRY_ALLOCATION, FOUNDER]);
    assert.equal(amounts.reduce((a, b) => a + b), CAP);
    // The bar: 72 + 18 + 10, no fourth segment.
    const flex = (cls) => Number(css.match(new RegExp(`\\.allocation-bar \\.${cls}\\{flex:(\\d+);`))?.[1]);
    assert.deepEqual([flex("mining"), flex("carry"), flex("founder")], [72, 18, 10]);
    assert.doesNotMatch(css, /\.allocation-bar \.team/);
    assert.match(css, /\.allocations\{display:grid;grid-template-columns:repeat\(3,1fr\)/);
    assert.equal([...html.matchAll(/<div class="allocation-bar"[^>]*>(.*?)<\/div><\/div>/g)][0][1].split("<div").length - 1, 3);
    // Nothing of the split before 2026-12-22.
    for (const gone of [/\bteam\b/i, /(?<![0-9])80,000 OBB/, /\b8% Bloch/, /(?<![0-9])8% of the cap/, /four allocations/i]) {
      assert.doesNotMatch(html, gone);
    }
  });
}

test("the explorer API converts the carry-over with the consensus allocation", () => {
  const api = repo("deploy/explorer-api/gnb_explorer_api.py");
  const m = api.match(/^CARRY_ALLOC = ([0-9_]+) \* 10\*\*8$/m);
  assert.ok(m, "CARRY_ALLOC");
  assert.equal(BigInt(m[1].replaceAll("_", "")) * SAT, CARRY_ALLOCATION);
  assert.match(api, /^CARRY_SOURCE = 3_810_744_000 \* 10\*\*8$/m);
  assert.match(carryover, /^pub const CARRYOVER_SOURCE_TOTAL_SAT: u64 = 3_810_744_000 \* SAT_PER_GNB;$/m);
});

test("the pages state who holds the carry-over as the snapshot gives it", async () => {
  const { gunzipSync } = await import("node:zlib");
  const rows = gunzipSync(readFileSync(new URL("../../genesis/bloch-g3-carryover.tsv.gz", import.meta.url))).toString("utf8").trimEnd().split("\n");
  const SOURCE = 3810744000n * SAT;
  const byKey = new Map();
  let total = 0n;
  for (const row of rows) {
    const f = row.split("\t");
    const converted = (BigInt(f[2]) * CARRY_ALLOCATION) / SOURCE;
    byKey.set(f[3], (byKey.get(f[3]) ?? 0n) + converted);
    total += converted;
  }
  assert.equal(total, CARRY_CONVERTED);
  assert.equal(byKey.size, 16);
  const ranked = [...byKey.entries()].sort((a, b) => (a[1] < b[1] ? 1 : a[1] > b[1] ? -1 : 0));
  const vesting = repo("crates/gnb-crypto/src/core/vesting.rs");
  const founderHash = "e986db5149cff7499b282a048272a09aff0af4ff";
  assert.ok(vesting.includes(founderHash), "the founder key hash of the consensus code");
  assert.equal(ranked[0][0], founderHash);
  const founder = ranked[0][1];
  const pct = (part, whole) => { const h = (part * 20000n + whole) / (whole * 2n); return `${h / 100n}.${String(h % 100n).padStart(2, "0")}%`; };
  const share = pct(founder, total);
  assert.equal(share, "93.94%");
  const whole = (founder / SAT).toLocaleString("en-US");
  assert.equal(whole, "169,093");
  for (const page of ["site/index.html", "brand/obenblock/obenblock-preview.html", "site/assets/explorer-views.js"]) {
    const text = repo(page);
    assert.ok(text.includes("16 keys"), `${page}: the number of keys`);
    assert.ok(text.includes(share), `${page}: the founder key's share`);
    assert.ok(text.includes(`${whole} OBB`), `${page}: the founder key's carry-over`);
    assert.match(text, /not locked/i, `${page}: the carry-over is not locked`);
    assert.doesNotMatch(text, /about 94%/, `${page}: the vaguer statement is gone`);
  }
});
