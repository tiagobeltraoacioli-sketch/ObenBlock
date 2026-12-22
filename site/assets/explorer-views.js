// Explorer views: pure functions from API data to markup (audit WAL-3).
// No DOM access, so `node --test site/tests/` can feed them hostile data.
// Every value goes through the `html` tagged template (escaped) and API
// fields are type-checked (hex64, address, num, sats) before use.
import { html, raw, hex64, address, num, numOr, sats, isHex } from "./safe.js";

export const SAT = 100000000n, CAP = 100000000000000n, CARRY = 17999999835393n;
// Founder allocation (core::vesting): 36 tranches of 100,000 OBB / 36 (the
// remainder in the last), tranche k spendable from height 1,051,200 + k × 87,600.
// It is the only locked allocation of the genesis ledger.
export const LOCK_TOTAL = 10000000000000n, LOCK_CLIFF = 1051200, LOCK_STEP = 87600, LOCK_N = 36;
export const unlockedSat = (h) => {
  const k = Math.max(0, Math.min(LOCK_N, Math.floor((h - LOCK_CLIFF) / LOCK_STEP)));
  const base = LOCK_TOTAL / BigInt(LOCK_N);
  return k === LOCK_N ? LOCK_TOTAL : base * BigInt(k);
};
export const TARGET = 30;
// SHA-256d difficulty on Bitcoin's scale: difficulty 1 is the target of compact
// bits 0x1d00ffff, ObenBlock's pow limit (docs/DESIGN-obenblock.md §4.2). The
// explorer API computes `difficulty` the same way (deploy/explorer-api).
export const DIFF1_TARGET = BigInt("0xffff" + "0".repeat(52));

// ── formatting ───────────────────────────────────────────────────────────────
export const int = (n) => numOr(n, (x) => x.toLocaleString("en-US"));
export function gnb(sat, { dp = 8, unit = true } = {}) {
  let v;
  if (typeof sat === "string" && /^-?\d{1,30}$/.test(sat)) v = BigInt(sat);
  else if (typeof sat === "number" && Number.isSafeInteger(sat)) v = BigInt(sat);
  else if (typeof sat === "bigint") v = sat;
  else return html`—`;
  const neg = v < 0n; if (neg) v = -v;
  const whole = (v / SAT).toLocaleString("en-US");
  const frac = (v % SAT).toString().padStart(8, "0").slice(0, dp).replace(/0+$/, "");
  return html`${neg ? "−" : ""}${whole}${frac ? "." + frac : ""}${unit ? raw(" <small>OBB</small>") : ""}`;
}
export function compact(sat) {
  const v = sats(sat) ?? 0n;
  const g = Number(v / 1000000n) / 100;
  if (g >= 1e6) return (g / 1e6).toFixed(2) + "M";
  if (g >= 1e3) return (g / 1e3).toFixed(1) + "k";
  return g.toFixed(2);
}
export const short = (h, n = 10) => {
  const s = String(h ?? "");
  return s.length > 2 * n ? `${s.slice(0, n)}…${s.slice(-6)}` : s;
};
export function ago(ts) {
  const t = num(ts);
  if (!Number.isFinite(t)) return "—";
  const s = Math.max(0, Math.floor(Date.now() / 1000 - t));
  if (s < 60) return `${s}s ago`; if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}m ago`;
  return `${Math.floor(s / 86400)}d ago`;
}
export const utc = (ts) => {
  const t = num(ts);
  if (!Number.isFinite(t)) return "—";
  const d = new Date(t * 1000);
  return Number.isNaN(d.getTime()) ? "—" : d.toISOString().replace("T", " ").replace(".000Z", " UTC");
};
// SHA-256d hashrate: CPU miners (MH/s) up to rented ASIC fleets (PH/s, EH/s).
export function hashrate(v) {
  let h = num(v); if (!Number.isFinite(h)) return "—";
  const u = ["H/s", "kH/s", "MH/s", "GH/s", "TH/s", "PH/s", "EH/s", "ZH/s"]; let i = 0;
  while (h >= 1000 && i < u.length - 1) { h /= 1000; i++; }
  return `${h.toFixed(h < 10 ? 2 : 1)} ${u[i]}`;
}
const SCALE = [[1e15, "P"], [1e12, "T"], [1e9, "G"], [1e6, "M"], [1e3, "k"]];
export const diff = (v) => numOr(v, (d) => {
  for (const [f, u] of SCALE) if (d >= f) return (d / f).toFixed(2) + u;
  return d >= 1 ? d.toFixed(2) : d.toPrecision(3);
});
/** Difficulty of a big-endian target (hex), Bitcoin's scale. */
export function targetDifficulty(targetHex) {
  if (!isHex(targetHex) || !targetHex.replace(/^0x/i, "")) return 0;
  const target = BigInt("0x" + targetHex.replace(/^0x/i, ""));
  if (target <= 0n) return 0;
  // Keep 6 significant fractional digits without losing BigInt precision.
  return Number((DIFF1_TARGET * 1000000n) / target) / 1000000;
}

export const link = {
  block: (h, t) => html`<a class="mono" href="#/block/${hex64(h)}">${t ?? short(hex64(h))}</a>`,
  tx: (h, t) => html`<a class="mono" href="#/tx/${hex64(h)}">${t ?? short(hex64(h))}</a>`,
  addr: (a, t) => {
    const ok = address(a);
    return ok ? html`<a class="mono" href="#/address/${ok}">${t ? address(t) || t : short(ok, 9)}</a>` : html`<span class="muted">unknown</span>`;
  },
};
export const copyBtn = (v) => html`<button class="copy" data-copy="${v}" aria-label="Copy">copy</button>`;
const BADGES = {
  chain: raw(`<span class="badge"><i class="dot chain"></i>Selected chain</span>`),
  blue: raw(`<span class="badge"><i class="dot blue"></i>Blue · merged</span>`),
  red: raw(`<span class="badge"><i class="dot red"></i>Red · merged, no reward priority</span>`),
  pending: raw(`<span class="badge"><i class="dot pending"></i>Not yet merged</span>`),
};
export const colourBadge = (c) => (Object.hasOwn(BADGES, c) ? BADGES[c] : html`<span class="badge">${c}</span>`);
// PoWit finality (the explorer API's `finality`): final at or below the
// finalized checkpoint, pending above it, off-chain when nothing merged it.
const FINALITY = {
  finalized: raw(`<span class="badge final"><i class="dot final"></i>Finalized by PoWit</span>`),
  pending: raw(`<span class="badge"><i class="dot pending"></i>Not final yet</span>`),
  "off-chain": raw(`<span class="badge"><i class="dot red"></i>Off the selected chain</span>`),
  // A blue/red block a chain block merged: ObenBlock never applies a
  // mergeset, so it is never "finalized" (deploy/explorer-api merged_finality).
  "merged-not-applied": raw(`<span class="badge"><i class="dot red"></i>Merged, not applied</span>`),
};
export const finalityBadge = (f) => (Object.hasOwn(FINALITY, f) ? FINALITY[f] : "");
const FINAL_SHORT = { finalized: "final", pending: "pending", "off-chain": "off-chain", "merged-not-applied": "not applied" };
export const finalityShort = (f) => (Object.hasOwn(FINAL_SHORT, f) ? FINAL_SHORT[f] : "—");
const COLOURS = new Set(["chain", "blue", "red", "pending"]);
const colourOf = (c) => (COLOURS.has(c) ? c : "pending");
export const loading = (label = "Loading") => html`<div class="empty"><span class="skel"></span>&nbsp; ${label}…</div>`;
export const fail = (e) => html`<div class="err">${e?.message || e}</div>`;
const arr = (v) => (Array.isArray(v) ? v : []);
const pctWidth = (v) => numOr(v, (n) => Math.min(100, Math.max(0, n)).toFixed(4), "0");

// ── charts (single series, brand mark colour, hover tooltips) ────────────────
export function lineChart(points, { yLabel, fmt, height = 180 }) {
  if (points.length < 2) return html`<div class="empty">Not enough data yet.</div>`;
  const W = 640, H = height, P = { l: 48, r: 10, t: 10, b: 22 };
  const xs = points.map((p) => p.x), ys = points.map((p) => p.y);
  const x0 = Math.min(...xs), x1 = Math.max(...xs), y0 = 0, y1 = Math.max(...ys) * 1.1 || 1;
  const X = (x) => P.l + ((x - x0) / (x1 - x0 || 1)) * (W - P.l - P.r), Y = (y) => H - P.b - ((y - y0) / (y1 - y0)) * (H - P.t - P.b);
  const ticks = [0, .25, .5, .75, 1].map((f) => y0 + f * (y1 - y0));
  const d = points.map((p, i) => `${i ? "L" : "M"}${X(p.x).toFixed(1)},${Y(p.y).toFixed(1)}`).join("");
  const area = `${d}L${X(x1).toFixed(1)},${Y(0)}L${X(x0).toFixed(1)},${Y(0)}Z`;
  const id = "c" + Math.random().toString(36).slice(2, 8);
  // Labels are `html` markup built here; the JSON is escaped into the attribute.
  const data = JSON.stringify(points.map((p) => [X(p.x), Y(p.y), String(p.label)]));
  return html`<div class="chart" data-chart="${id}" data-points="${data}">
  <svg viewBox="0 0 ${W} ${H}" role="img" aria-label="${yLabel}">
   <defs><linearGradient id="${id}g" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="var(--mark)" stop-opacity=".28"/><stop offset="1" stop-color="var(--mark)" stop-opacity="0"/></linearGradient></defs>
   <g class="grid">${ticks.map((t) => html`<line x1="${P.l}" x2="${W - P.r}" y1="${Y(t)}" y2="${Y(t)}"/>`)}</g>
   <g class="axis">${ticks.map((t) => html`<text x="${P.l - 8}" y="${Y(t) + 3}" text-anchor="end">${fmt(t)}</text>`)}</g>
   <path d="${area}" fill="url(#${id}g)"/>
   <path d="${d}" fill="none" stroke="var(--mark)" stroke-width="2" stroke-linejoin="round" stroke-linecap="round"/>
   <line class="xh" x1="0" x2="0" y1="${P.t}" y2="${H - P.b}" stroke="var(--line-2)" stroke-width="1" opacity="0"/>
   <circle class="xd" r="4.5" fill="var(--mark)" stroke="var(--void)" stroke-width="2" opacity="0"/>
   <rect x="${P.l}" y="0" width="${W - P.l - P.r}" height="${H}" fill="transparent" class="hit"/>
  </svg><div class="tip"></div></div>`;
}
export function barChart(bins, { fmt, height = 180 }) {
  const W = 640, H = height, P = { l: 40, r: 6, t: 10, b: 26 };
  const max = Math.max(1, ...bins.map((b) => b.y));
  const bw = (W - P.l - P.r) / bins.length;
  const Y = (y) => H - P.b - (y / max) * (H - P.t - P.b);
  const ticks = [0, .5, 1].map((f) => Math.round(f * max));
  return html`<div class="chart" data-bars>
  <svg viewBox="0 0 ${W} ${H}" role="img" aria-label="Histogram">
   <g class="grid">${ticks.map((t) => html`<line x1="${P.l}" x2="${W - P.r}" y1="${Y(t)}" y2="${Y(t)}"/>`)}</g>
   <g class="axis">${ticks.map((t) => html`<text x="${P.l - 8}" y="${Y(t) + 3}" text-anchor="end">${t}</text>`)}
   ${bins.map((b, i) => html`<text x="${P.l + i * bw + bw / 2}" y="${H - 8}" text-anchor="middle">${b.x}</text>`)}</g>
   ${bins.map((b, i) => { const x = P.l + i * bw + 1, h = Math.max(0, H - P.b - Y(b.y)), y = Y(b.y);
      return html`<g class="bar-g" data-tip="${String(fmt(b))}"><rect x="${x}" y="${P.t}" width="${bw - 2}" height="${H - P.t - P.b}" fill="transparent"/>${b.y ? html`<path d="M${x},${y + h}V${y + Math.min(4, h)}Q${x},${y} ${x + Math.min(4, (bw - 2) / 2)},${y}H${x + bw - 2 - Math.min(4, (bw - 2) / 2)}Q${x + bw - 2},${y} ${x + bw - 2},${y + Math.min(4, h)}V${y + h}Z" fill="var(--mark)"/>` : ""}</g>`; })}
  </svg><div class="tip"></div></div>`;
}

// ── DAG drawing ──────────────────────────────────────────────────────────────
export function dagSvg(nodesIn, { height = 230, compactMode = false } = {}) {
  const nodes = arr(nodesIn).filter((n) => n && hex64(n.hash) && Number.isFinite(num(n.blue_score)));
  if (!nodes.length) return html`<div class="empty">No blocks yet.</div>`;
  const byScore = new Map();
  for (const n of nodes) { const s = num(n.blue_score); if (!byScore.has(s)) byScore.set(s, []); byScore.get(s).push(n); }
  const scores = [...byScore.keys()].sort((a, b) => a - b);
  const colW = compactMode ? 34 : 46, H = height, padX = 24;
  const W = Math.max(padX * 2 + (scores.length - 1) * colW, 320);
  const pos = new Map();
  scores.forEach((s, i) => {
    const col = byScore.get(s).sort((a, b) => (a.colour === "chain" ? -1 : b.colour === "chain" ? 1 : a.hash < b.hash ? -1 : 1));
    col.forEach((n, j) => {
      const lane = j === 0 ? 0 : (j % 2 ? 1 : -1) * Math.ceil(j / 2);
      pos.set(n.hash, { x: padX + i * colW, y: H / 2 + lane * 44, n });
    });
  });
  const edges = [], dots = [];
  for (const [, p] of pos) for (const par of arr(p.n.parents)) {
    const q = pos.get(par); if (!q) continue;
    const sp = par === p.n.selected_parent && p.n.colour === "chain";
    const mx = (p.x + q.x) / 2;
    edges.push(html`<path class="edge${sp ? " sp" : ""}" d="M${q.x},${q.y}C${mx},${q.y} ${mx},${p.y} ${p.x},${p.y}"/>`);
  }
  for (const [h, p] of pos) {
    const c = colourOf(p.n.colour), r = c === "chain" ? 9 : 7;
    const fill = c === "chain" ? "var(--dag-chain)" : c === "blue" ? "var(--dag-blue)" : "var(--void)";
    const stroke = c === "red" ? raw(`stroke="var(--dag-red)" stroke-width="2.5" stroke-dasharray="3 2.5"`) : c === "pending" ? raw(`stroke="var(--mute)" stroke-width="2"`) : raw(`stroke="var(--void)" stroke-width="2"`);
    dots.push(html`<a href="#/block/${h}"><title>${`${c} · height ${int(p.n.height)} · blue score ${int(p.n.blue_score)} · ${short(h)}`}</title><circle cx="${p.x}" cy="${p.y}" r="${r}" fill="${fill}" ${stroke}/></a>`);
  }
  return html`<div class="dag"><svg width="${W}" height="${H}" viewBox="0 0 ${W} ${H}" role="img" aria-label="Recent block DAG">${edges}${dots}</svg></div>
  <div class="legend" style="margin-top:12px"><span><i class="dot chain"></i>Selected chain</span><span><i class="dot blue"></i>Blue (merged)</span><span><i class="dot red"></i>Red (merged, outside k-cluster)</span><span><i class="dot pending"></i>Tip, not yet merged</span><span>Left → right: blue score</span></div>`;
}

// ── tables and cards ─────────────────────────────────────────────────────────
export function blocksTable(blocksIn, freshSet = new Set()) {
  const blocks = arr(blocksIn);
  if (!blocks.length) return html`<div class="empty">No blocks.</div>`;
  return html`<div class="tablewrap"><table><thead><tr><th class="num">Height</th><th>Block</th><th>Age</th><th>Miner</th><th class="num">Reward</th><th class="hide-sm">Finality</th><th class="num hide-sm">Txs</th><th class="num hide-sm">Merged</th><th class="num hide-sm">Difficulty</th></tr></thead><tbody>
  ${blocks.map((b) => html`<tr class="${freshSet.has(b.hash) ? "fresh" : ""}"><td class="num mono">${int(b.height)}</td><td>${link.block(b.hash)}</td><td class="muted">${ago(b.timestamp)}</td><td>${link.addr(b.miner)}</td><td class="num amount">${b.reward ? gnb(b.reward, { dp: 4 }) : "—"}</td><td class="hide-sm muted">${finalityShort(b.finality)}</td><td class="num hide-sm">${int(b.tx_count)}</td><td class="num hide-sm">${int(b.merged)}${num(b.reds) > 0 ? html` <span class="muted">(${int(b.reds)} red)</span>` : ""}</td><td class="num hide-sm mono">${b.difficulty ? diff(b.difficulty) : "—"}</td></tr>`)}
  </tbody></table></div>`;
}

export function txCard(t, standalone = false, offChain = false) {
  const ins = t.coinbase
    ? html`<li><span class="meta">Coinbase</span><span class="addr">${arr(t.inputs)[0]?.coinbase || ""}</span></li>`
    : arr(t.inputs).map((i) => html`<li><span class="amt">${i.value ? gnb(i.value) : html`<span class="muted">value from carryover</span>`}</span><span class="addr">${link.addr(i.address, i.address)}</span><span class="meta">${link.tx(i.prev_txid, short(hex64(i.prev_txid), 8))}:${int(i.prev_index)}</span></li>`);
  const outs = arr(t.outputs).map((o) => html`<li><span class="amt">${gnb(o.value)}</span><span class="addr">${link.addr(o.address, o.address)}</span><span class="meta">#${int(o.index)} · ${offChain ? "not applied" : o.spent ? "spent" : "unspent"}</span></li>`);
  return html`<div style="border-top:1px solid var(--line);padding-top:16px;margin-top:16px">
   ${standalone ? "" : html`<div class="cardhead" style="margin-bottom:10px"><div>${link.tx(t.txid, short(hex64(t.txid), 14))} ${t.coinbase ? raw(`<span class="badge" style="margin-left:6px">coinbase</span>`) : ""}</div><span class="note">${int(t.size)} bytes${t.fee ? html` · fee ${gnb(t.fee)}` : ""}</span></div>`}
   <div class="io"><ul aria-label="Inputs">${ins}</ul><div class="arrow">→</div><ul aria-label="Outputs">${outs}</ul></div></div>`;
}

// ── pages ────────────────────────────────────────────────────────────────────
export const homeHead = () => html`<div class="pagehead"><span class="eyebrow">ObenBlock mainnet</span><h1>Network overview</h1><p class="sub">A BlockDAG mined with SHA-256d and finalized by PoWit. Live data, refreshed every 10 seconds.</p></div><div id="h-stats">${loading("Reading the chain")}</div><div id="h-rest"></div>`;

export function homeStats({ dag, supply, stats, pct, chain, mem, pw = null }) {
  const height = num(supply.current_height);
  const issued = sats(supply.issued_sat) ?? 0n, unlocked = Number.isSafeInteger(height) ? unlockedSat(height) : 0n;
  const locked = LOCK_TOTAL - unlocked, total = CARRY + issued + unlocked;
  const nextHalving = num(supply.next_halving_height) - num(supply.current_height);
  const stat = (k, v, d, hot = false) => html`<div class="stat"><span class="k">${k}</span><span class="v ${hot ? "hot" : ""}">${v}</span>${d ? html`<span class="d">${d}</span>` : ""}</div>`;
  const pctCarry = Number((CARRY * 10000n) / CAP) / 100, pctMined = Number((issued * 1000000n) / CAP) / 10000;
  const first = arr(chain.blocks)[0];
  return html`<div class="stats">
   ${stat("Chain height", int(dag.tip_height), `blue score ${int(dag.tip_blue_score)} · ${int(dag.block_count)} blocks in DAG · ${int(dag.tip_count)} tips (k = ${numOr(dag.k)})`, true)}
   ${stat("Block time", `${numOr(pct.p50_secs)}s`, `median of last ${numOr(pct.window)} · mean ${numOr(pct.avg_secs, (n) => n.toFixed(1))}s · target ${numOr(pct.target_secs)}s`)}
   ${stat("Hashrate", hashrate(stats.hashrate_hs), "SHA-256d hashes per second")}
   ${stat("Difficulty", diff(first?.difficulty || 0), `ASERT · bits ${first?.bits || ""}`)}
   ${stat("Circulating", compact(total.toString()), html`of 1M OBB cap · ${pctCarry.toFixed(2)}% carryover + ${pctMined.toFixed(4)}% mined · ${compact(locked.toString())} founder locked<div class="meter" aria-hidden="true"><i style="width:${pctWidth(pctCarry)}%;background:var(--mark)"></i><i style="width:${pctWidth(Math.max(pctMined, 0.3))}%;background:var(--fluor-hi)"></i></div>`)}
   ${stat("Block reward", numOr(supply.subsidy_per_block_sat, (n) => (n / 1e8).toFixed(4)), `OBB · next halving in ${int(nextHalving)} blocks`)}
   ${stat("Mempool", int(mem.size), `min fee ${numOr(supply.min_tx_fee_sat, (n) => (n / 1e8).toFixed(4))} OBB`)}
   ${finalityStat(stat, dag, pw)}
  </div>`;
}

/** The home page's PoWit finality tile: the finalized checkpoint the node
 *  reports (getpowitinfo), how far below the tip it is, and the epoch. */
function finalityStat(stat, dag, pw) {
  const fin = pw && typeof pw === "object" ? pw.finalized : null;
  const f = num(fin?.block_height ?? dag.finalized_height);
  if (!Number.isSafeInteger(f)) return stat("PoWit finality", "—", "no finalized checkpoint yet (the witness set forms over the first epochs)");
  const behind = num(dag.tip_height) - f;
  return stat("PoWit finality", html`<a href="#/finality">#${int(f)}</a>`,
    `${Number.isSafeInteger(behind) ? `${int(behind)} blocks below the tip` : ""}${Number.isSafeInteger(num(pw?.epoch)) ? ` · epoch ${int(pw.epoch)}` : ""}${pw?.witness_set ? ` · ${int(pw.witness_set.size)} witnesses` : ""}`);
}

export function homeRest({ dagWindow, chain, fresh, hist }) {
  const pts = arr(hist.points).filter((p) => Number.isFinite(num(p.timestamp)) && isHex(p.target_hex) && p.target_hex.length > 0).slice().reverse();
  const diffPts = pts.map((p) => ({ x: num(p.timestamp), y: targetDifficulty(p.target_hex), label: html`<b>height ${int(p.height)}</b> · ${p.bits_hex} · ${utc(p.timestamp)}` }));
  const gaps = []; for (let i = 1; i < pts.length; i++) gaps.push(Math.max(0, num(pts[i].timestamp) - num(pts[i - 1].timestamp)));
  const edges = [0, 10, 20, 30, 40, 50, 60, 90, 120, 180, 300];
  const bins = edges.map((e, i) => ({ x: i === edges.length - 1 ? `${e}+` : `${e}–${edges[i + 1]}`, lo: e, hi: edges[i + 1] ?? Infinity, y: 0 }));
  for (const g of gaps) bins.find((b) => g >= b.lo && g < b.hi).y++;
  const nodes = arr(dagWindow.nodes);
  return html`
   <section class="block card"><div class="cardhead"><h2>Block DAG</h2><span class="live"><i></i>live · last ${nodes.length} blocks</span></div>${dagSvg(nodes)}</section>
   <section class="block card"><div class="cardhead"><h2>Latest chain blocks</h2><a class="note" href="#/blocks">All blocks →</a></div>${blocksTable(chain.blocks, fresh)}</section>
   <div class="grid2 block" style="margin-top:22px">
    <section class="card"><div class="cardhead"><h2>Difficulty</h2><span class="note">SHA-256d, Bitcoin scale (1 = bits 0x1d00ffff), last ${pts.length} blocks</span></div>${lineChart(diffPts, { yLabel: "Difficulty", fmt: (v) => diff(v) })}</section>
    <section class="card"><div class="cardhead"><h2>Time between blocks</h2><span class="note">seconds, last ${gaps.length} intervals · target ${TARGET}s</span></div>${barChart(bins, { fmt: (b) => html`<b>${b.y} blocks</b> · ${b.lo}${b.hi === Infinity ? "+" : "–" + b.hi} s` })}</section>
   </div>`;
}

export const blocksHead = () => html`<div class="pagehead"><span class="eyebrow">Selected chain</span><h1>Blocks</h1><p class="sub">Chain blocks, newest first. Blocks merged off the chain are listed in each chain block's mergeset.</p></div><div class="card" id="b-list">${loading()}</div>`;

export function blocksPage(r, page, per) {
  const pages = Math.max(1, Math.ceil(numOr(r.chain_length, (n) => n, 0) / per));
  const off = raw(`aria-disabled="true" style="opacity:.4;pointer-events:none"`);
  return html`${blocksTable(r.blocks)}<div class="pager"><span>page ${page + 1} of ${pages}</span>
   <a class="btn ghost" ${page ? html`href="#/blocks/${page - 1}"` : off}>← Newer</a>
   <a class="btn ghost" ${page + 1 < pages ? html`href="#/blocks/${page + 1}"` : off}>Older →</a></div>`;
}

export const dagHead = () => html`<div class="pagehead"><span class="eyebrow">GhostDAG · k = 10</span><h1>The block DAG</h1><p class="sub">Every block points to all tips it knew about. GhostDAG picks a selected parent chain and colours each merged block blue (inside the k-cluster) or red. Click any block.</p></div><div class="card" id="d-dag">${loading()}</div>`;

export function blockPage(b, full = null) {
  const chip = (h, cls) => html`<a class="chip" href="#/block/${hex64(h)}"><i class="dot ${cls}"></i>${short(hex64(h), 8)}</a>`;
  const chips = (list, cls) => arr(list).length ? html`<div class="chips">${arr(list).map((h) => chip(h, cls))}</div>` : html`<span class="muted">none</span>`;
  const txs = arr(b.transactions);
  const cb = txs[0];
  const offChain = b.colour !== "chain";
  const pw = full && typeof full === "object" && full.powit && typeof full.powit === "object" ? full.powit : null;
  return html`<div class="pagehead"><span class="eyebrow">Block</span><h1>Block ${int(b.height)}</h1><div class="hash">${hex64(b.hash)}${copyBtn(hex64(b.hash))}</div><div>${colourBadge(b.colour)} ${finalityBadge(b.finality)}</div></div>
  <div class="grid2">
   <section class="card"><div class="cardhead"><h2>Header</h2><span class="note">SHA-256d · 80-byte header</span></div><div class="kv">
    <div>Timestamp</div><div>${utc(b.timestamp)} <span class="muted">(${ago(b.timestamp)})</span></div>
    <div>Height · blue score</div><div class="mono">${int(b.height)} · ${int(b.blue_score)}</div>
    <div>Confirmations</div><div class="mono">${int(b.confirmations)} <span class="muted">blue score</span></div>
    <div>Finality</div><div>${b.finality === "finalized" ? "Finalized by PoWit: no reorganization can remove it." : b.finality === "pending" ? html`Above the finalized checkpoint (#${int(b.finalized_height)}).` : b.finality === "off-chain" ? "Not merged by the selected chain." : b.finality === "merged-not-applied" ? "Merged by the selected chain but not applied: its transactions and reward never take effect." : html`<span class="muted">not reported</span>`}</div>
    <div>Difficulty</div><div class="mono">${b.difficulty ? diff(b.difficulty) : "—"} <span class="muted">bits ${b.bits || ""}</span></div>
    ${hex64(b.pow_hash) ? html`<div>PoW hash</div><div class="hash" title="The block id in the byte order Bitcoin tools display">${hex64(b.pow_hash)}</div>` : ""}
    <div>Version · nonce</div><div class="mono">${b.version !== undefined && b.version !== null ? html`0x${numOr(b.version, (v) => (v >>> 0).toString(16).padStart(8, "0"))}` : "—"} · ${b.nonce ?? "—"}</div>
    <div>Merkle root</div><div class="hash">${b.merkle_root || "—"}</div>
    <div>Size</div><div class="mono">${b.size ? html`${int(b.size)} bytes` : "—"}</div>
    <div>Miner</div><div class="hash">${cb ? link.addr(arr(cb.outputs)[0]?.address, arr(cb.outputs)[0]?.address) : "—"}</div>
    <div>Reward</div><div class="amount">${cb ? gnb(cb.total_out) : "—"}${cb && offChain ? raw(`<div class="muted" style="font-family:var(--f-text);font-size:.85rem">Not credited: only selected-chain blocks apply their transactions to the ledger.</div>`) : ""}</div>
   </div></section>
   <section class="card"><div class="cardhead"><h2>Place in the DAG</h2></div><div class="kv">
    <div>Selected parent</div><div>${hex64(b.selected_parent) ? chip(b.selected_parent, "chain") : html`<span class="muted">genesis</span>`}</div>
    <div>Parents (${arr(b.parents).length})</div><div>${chips(b.parents, "pending")}</div>
    <div>Merged blue (${arr(b.mergeset_blues).length})</div><div>${chips(b.mergeset_blues, "blue")}</div>
    <div>Merged red (${arr(b.mergeset_reds).length})</div><div>${chips(b.mergeset_reds, "red")}</div>
    ${hex64(b.merged_by) ? html`<div>Merged by</div><div>${chip(b.merged_by, "chain")}</div>` : ""}
    ${hex64(b.next_chain_block) ? html`<div>Next chain block</div><div>${chip(b.next_chain_block, "chain")}</div>` : ""}
    <div>Blue work</div><div class="mono">${int(b.blue_work)}</div>
   </div></section>
  </div>
  ${pw ? html`<section class="block card"><div class="cardhead"><h2>PoWit</h2><span class="note">witness shares and attestations carried by this block</span></div><div class="kv">
    <div>Witness shares</div><div class="mono">${arr(pw.shares).length}</div>
    <div>Attestations</div><div>${arr(pw.attestations).length ? arr(pw.attestations).map((a) => html`<div class="mono" style="font-size:.82rem">${short(isHex(a.witness) ? a.witness : "", 8)} · slot ${int(a.source?.slot)} → ${int(a.target?.slot)} · KES epoch ${int(a.kes_epoch)}</div>`) : html`<span class="muted">none</span>`}</div>
    <div>Equivocation proofs</div><div class="mono">${arr(pw.evidence).length}</div>
  </div></section>` : ""}
  <section class="block card"><div class="cardhead"><h2>Transactions (${txs.length})</h2>${offChain ? raw(`<span class="note">off the selected chain · not applied</span>`) : ""}</div>${txs.length ? txs.map((t) => txCard(t, false, offChain)) : raw(`<div class="empty">Block body not stored on this node.</div>`)}</section>`;
}

export function txPage(r) {
  const t = r.transaction || {};
  const mempool = r.status === "mempool";
  return html`<div class="pagehead"><span class="eyebrow">Transaction</span><h1>${t.coinbase ? "Coinbase transaction" : "Transaction"}</h1><div class="hash">${hex64(t.txid)}${copyBtn(hex64(t.txid))}</div><div>${mempool ? raw(`<span class="badge"><i class="dot pending"></i>In mempool</span>`) : colourBadge(r.block_colour)}</div></div>
  <section class="card"><div class="kv">
   <div>Status</div><div>${mempool ? "Waiting in the mempool" : html`Confirmed in ${link.block(r.block_hash)} at height ${int(r.block_height)}`}</div>
   <div>Finality</div><div>${finalityBadge(r.finality) || html`<span class="muted">not reported</span>`}</div>
   ${r.timestamp ? html`<div>Time</div><div>${utc(r.timestamp)} <span class="muted">(${ago(r.timestamp)})</span></div>` : ""}
   <div>Total out</div><div class="amount">${gnb(t.total_out)}</div>
   <div>Fee</div><div class="amount">${t.fee ? gnb(t.fee) : t.coinbase ? "—" : raw(`<span class="muted">unknown (spends carryover outputs)</span>`)}</div>
   <div>Size</div><div class="mono">${int(t.size)} bytes</div>
  </div>${txCard(t, true, !mempool && r.block_colour !== "chain")}</section>`;
}

export function addressPage(addrIn, h, carry, page, per) {
  const addr = address(addrIn);
  const pages = Math.max(1, Math.ceil(numOr(h.total, (n) => n, 0) / per));
  const balance = sats(h.balance) ?? 0n;
  const items = arr(h.items);
  const off = raw(`style="opacity:.4;pointer-events:none"`);
  const inCarry = carry && carry.in_carryover === true;
  // B1-T11: "Older" follows the page's cursor; "Newer" uses the offset form,
  // which the node serves up to max_offset (deeper: back to the newest page).
  const cursor = typeof h.next_cursor === "string" && /^[0-9a-f]{32}$/.test(h.next_cursor) ? h.next_cursor : null;
  const maxOffset = numOr(h.max_offset, (n) => n, 10000);
  const newer = page === 0 ? off : (page - 1) * per <= maxOffset ? html`href="#/address/${addr}/${page - 1}"` : html`href="#/address/${addr}"`;
  return html`<div class="pagehead"><span class="eyebrow">Address</span><h1 class="amount" style="font-family:var(--f-display)">${gnb(h.balance)}</h1><div class="hash">${addr}${copyBtn(addr)}</div></div>
  <div class="grid2">
   <section class="card"><div class="kv">
    <div>Balance</div><div class="amount">${gnb(h.balance)}</div>
    <div>Unspent outputs</div><div class="mono">${int(h.utxo_count)}</div>
    <div>Share of 1M cap</div><div class="mono">${(Number((balance * 1000000n) / CAP) / 10000).toFixed(4)}%</div>
    <div>Transactions</div><div class="mono">${int(h.total)} <span class="muted">indexed movements</span></div>
   </div></section>
   <section class="card"><div class="cardhead"><h2>Bloch carryover</h2></div>${inCarry
      ? html`<div class="kv"><div>Received at genesis</div><div class="amount">${gnb(carry.amount)}</div><div>From Bloch G3</div><div class="mono">${int(((sats(carry.bloch_amount) ?? 0n) / SAT).toString())} BLCH · ${int(carry.utxos)} outputs</div></div><p class="muted" style="margin-top:12px;font-size:.9rem">Same owner hash as the Bloch Genesis-3 address <span class="mono">bloch1q${addr.slice(5)}</span> and the GnB address <span class="mono">gnb1q${addr.slice(5)}</span>, converted at 1,000,000 OBB for 3,810,744,000 BLCH.</p>`
      : raw(`<p class="muted">This address held nothing in the Bloch Genesis-3 snapshot.</p>`)}</section>
  </div>
  <section class="block card"><div class="cardhead"><h2>History</h2><span class="note">newest first</span></div>
  ${items.length ? html`<div class="tablewrap"><table><thead><tr><th class="num">Height</th><th>Transaction</th><th>Direction</th><th class="hide-sm">Finality</th><th class="num">Amount</th></tr></thead><tbody>
   ${items.map((i) => { const incoming = i.direction === "in"; return html`<tr><td class="num mono">${int(i.height)}</td><td>${link.tx(i.txid)}</td><td>${incoming ? "received" : "sent"}</td><td class="hide-sm muted">${finalityShort(i.finality)}</td><td class="num amount ${incoming ? "pos" : "neg"}">${incoming ? "+" : "−"}${gnb(i.amount)}</td></tr>`; })}
  </tbody></table></div><div class="pager"><span>page ${page + 1} of ${pages}</span>
   <a class="btn ghost" ${newer}>← Newer</a>
   <a class="btn ghost" ${cursor ? html`href="#/address/${addr}/${page + 1}/${cursor}"` : page + 1 < pages ? html`href="#/address/${addr}/${page + 1}"` : off}>Older →</a></div>`
   : html`<div class="empty">${inCarry ? "No on-chain movements yet; the balance comes from the genesis carryover." : "No movements yet."}</div>`}</section>`;
}

export const holdersHead = () => html`<div class="pagehead"><span class="eyebrow">Distribution</span><h1>Holders</h1><p class="sub">Balances from the UTXO set: the converted Bloch Genesis-3 carryover plus everything mined since genesis.</p></div><div id="ho">${loading()}</div>`;

export function holdersPage(rich, dist) {
  const tiers = arr(dist.tiers);
  const max = Math.max(...tiers.map((t) => numOr(t.pct_of_supply, (n) => n, 0)), 1);
  return html`
  <div class="callout" style="margin-bottom:20px">The carryover is concentrated and not locked, for any key: the Bloch Genesis-3 snapshot has 16 keys; one of them, the founder key, holds 93.94% of the carryover (169,093 OBB), spendable from the first block, and key be7c81…65e6 holds 4.65%. The founder allocation of 100,000 OBB on the same key is locked; with it the founder key has 26.9% of the cap.</div>
  <section class="card"><div class="cardhead"><h2>By balance</h2><span class="note">${int(dist.holders)} addresses · ${gnb(dist.total_supply, { dp: 2 })}</span></div>
   <div class="tablewrap"><table><thead><tr><th>Balance</th><th class="num">Addresses</th><th class="num">OBB</th><th style="width:40%">Share of supply</th></tr></thead><tbody>
   ${tiers.map((t) => { const pct = numOr(t.pct_of_supply, (n) => n, 0); return html`<tr><td class="mono">${String(t.label ?? "").replace(/\bGNB\b/g, "OBB")}</td><td class="num">${int(t.address_count)}</td><td class="num amount">${gnb(t.total_sats, { dp: (sats(t.total_sats) ?? 0n) < SAT ? 8 : 2 })}</td><td><div style="display:flex;align-items:center;gap:10px"><div class="bartrack" style="flex:1"><div class="bar" style="width:${pctWidth((pct / max) * 100)}%"></div></div><span class="mono muted" style="width:7ch;text-align:right">${pct.toFixed(pct < 0.01 ? 4 : 2)}%</span></div></td></tr>`; })}
   </tbody></table></div></section>
  <section class="block card"><div class="cardhead"><h2>Top holders</h2><span class="note">updated every ~2 minutes</span></div>
   <div class="tablewrap"><table><thead><tr><th class="num">#</th><th>Address</th><th class="num">Balance</th><th class="num hide-sm">Outputs</th><th class="num">Share</th></tr></thead><tbody>
   ${arr(rich.items).map((i) => { const share = numOr(i.share, (n) => n, 0); return html`<tr><td class="num mono">${int(i.rank)}</td><td>${link.addr(i.address)}</td><td class="num amount">${gnb(i.balance, { dp: 4 })}</td><td class="num hide-sm">${int(i.utxos)}</td><td class="num mono">${(share * 100).toFixed(share < 0.0001 ? 6 : 3)}%</td></tr>`; })}
   </tbody></table></div></section>`;
}

// ── PoWit finality ───────────────────────────────────────────────────────────
export const finalityHead = () => html`<div class="pagehead"><span class="eyebrow">PoWit</span><h1>Finality</h1><p class="sub">Witnesses earn their weight with SHA-256d witness shares and sign checkpoints with forward-secure KES keys. A checkpoint two thirds of the witness weight attests is finalized: no reorganization below it is accepted. Wallets and exchanges credit at finalized, not at a number of blocks.</p></div><div id="fi">${loading()}</div>`;

export function finalityPage(pw, info, blocks) {
  if (!pw || typeof pw !== "object") return html`<div class="err">The node did not report PoWit finality.</div>`;
  const cp = (c, label, cls) => (c && hex64(c.hash)
    ? html`<div class="stat ${cls}"><span class="k">${label}</span><div class="v">slot ${int(c.slot)}</div>${link.block(c.hash, `block #${int(c.block_height)}`)}</div>`
    : html`<div class="stat"><span class="k">${label}</span><div class="v">—</div><span class="muted">none yet</span></div>`);
  const ws = pw.witness_set && typeof pw.witness_set === "object" ? pw.witness_set : { size: 0, top: [] };
  const params = pw.params && typeof pw.params === "object" ? pw.params : {};
  const tip = num(pw.tip_height), fin = num(pw.finalized?.block_height);
  const atts = [];
  for (const b of arr(blocks)) for (const a of arr(b?.powit?.attestations)) atts.push({ a, hash: b.hash, height: b.height });
  const shares = arr(blocks).reduce((n, b) => n + arr(b?.powit?.shares).length, 0);
  const pin = info && typeof info === "object" ? info : null;
  return html`<div class="stats">
    ${cp(pw.finalized, "Finalized", "final")}
    ${cp(pw.justified, "Justified", "")}
    <div class="stat"><span class="k">Tip</span><div class="v">#${int(tip)}</div><span class="muted">${Number.isSafeInteger(tip) && Number.isSafeInteger(fin) ? `${int(tip - fin)} blocks above finality` : ""}</span></div>
    <div class="stat"><span class="k">Epoch</span><div class="v">${int(pw.epoch)}</div><span class="muted">${int(params.epoch_len)} blocks per epoch · checkpoint every ${int(params.checkpoint_interval)}</span></div>
   </div>
   <div class="grid2 block">
    <section class="card"><div class="cardhead"><h2>Witness set</h2><span class="note">${int(ws.size)} of ${int(params.max_witnesses)} seats · window ${int(params.window_epochs)} epochs</span></div>
     ${arr(ws.top).length ? html`<div class="tablewrap"><table><thead><tr><th>Witness key</th><th class="num">Weight</th></tr></thead><tbody>${arr(ws.top).map((w) => html`<tr><td class="mono">${short(isHex(w.key) ? w.key : "", 12)}</td><td class="num mono">${numOr(w.weight, (n) => n.toLocaleString("en-US"))}</td></tr>`)}</tbody></table></div>` : html`<div class="empty">No witness has weight yet: the set forms from witness shares over the first epochs.</div>`}
     <p class="note" style="margin-top:10px">Weight is witness-share work over the window, earned by mining, not stake. ${int(pw.barred_keys)} barred · ${int(pw.exited_keys)} exited · inactivity leak ${pw.inactivity_leak === "1/2" || pw.inactivity_leak === "1/16" ? pw.inactivity_leak : "—"}</p></section>
    <section class="card"><div class="cardhead"><h2>Finality pin</h2><span class="note">what this node treats as irreversible</span></div><div class="kv">
     <div>Pin</div><div>${pin && hex64(pin.pin?.hash) ? link.block(pin.pin.hash, `block #${int(pin.pin.block_height)}`) : html`<span class="muted">none</span>`}</div>
     <div>Origin</div><div class="mono">${pin && typeof pin.origin === "string" ? pin.origin : "—"}</div>
     <div>Bloch anchor</div><div>${pin && hex64(pin.anchor?.hash) ? link.block(pin.anchor.hash, `block #${int(pin.anchor.block_height)}`) : html`<span class="muted">none</span>`} ${pin && pin.anchor_status ? html`<span class="muted">(${String(pin.anchor_status)})</span>` : ""}</div>
     <div>Conflict</div><div>${pin && pin.conflict ? html`<span class="neg">conflicting finalized checkpoints: the operator decides</span>` : "none"}</div>
    </div></section>
   </div>
   <section class="block card"><div class="cardhead"><h2>Recent attestations</h2><span class="note">last ${arr(blocks).length} chain blocks · ${atts.length} attestations · ${shares} witness shares</span></div>
    ${atts.length ? html`<div class="tablewrap"><table><thead><tr><th>In block</th><th>Witness</th><th>Link</th><th class="num">KES epoch</th></tr></thead><tbody>${atts.map(({ a, hash, height }) => html`<tr><td>${link.block(hash, `#${int(height)}`)}</td><td class="mono">${short(isHex(a.witness) ? a.witness : "", 10)}</td><td class="mono">slot ${int(a.source?.slot)} → ${int(a.target?.slot)}</td><td class="num mono">${int(a.kes_epoch)}</td></tr>`)}</tbody></table></div>` : html`<div class="empty">No attestations in the recent chain blocks.</div>`}
   </section>`;
}
