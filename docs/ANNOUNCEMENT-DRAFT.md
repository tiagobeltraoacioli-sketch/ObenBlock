# Announcement draft: ObenBlock mainnet

Status: DRAFT, not published. Fill every `[AT LAUNCH: …]` value and check
it against docs/LAUNCH.md §4 before anyone posts this. This draft is for
the relaunch on kHeavyHash with a new genesis; the SHA-256d chain mined on
2026-10-19 is abandoned. Do not post it
before block 1 is in and the launch nodes pass `verify`
(deploy/obenblock-launch/LAUNCH-RUNBOOK.md, step 7, branch
`obenblock/launch-kit`).

---

## ObenBlock mainnet is live

ObenBlock (OBB) mainnet started on `[AT LAUNCH: LAUNCH_TIME UTC]`.

ObenBlock is a new proof-of-work chain built from the GnB-SMH code base. It
starts from a clean genesis. Blocks are mined with kHeavyHash, bit-exact
with Kaspa's function, so ASICs built for Kaspa compute its proof of work.
Bitcoin ASICs cannot mine it. Finality comes from PoWit witness votes
weighted by share work, under the PoCI rules.

**Check before you use it**

- Genesis block id (display order): `[AT LAUNCH: GENESIS_HASH]`
- Release: `[AT LAUNCH: release tag]`, `[AT LAUNCH: GitHub release URL]`, checksums in
  `SHA256SUMS`
- Chain id: `0x4F420001`
- P2P port 18110, DNS seed `seed.obenblock.xyz`, peers
  `[AT LAUNCH: seed peer multiaddrs]`

Compare the genesis id from more than one source: your own node
(`getblockhash 0`, reversed to display order), the release notes, the
repository (`docs/OBENBLOCK-GENESIS.md`, `reference/obb_genesis.py
--check`) and obenblock.xyz. How: docs/LAUNCH.md §4.

**What is in it**

- kHeavyHash proof of work with 30 s blocks, ASERT, and stall relief that
  eases a late block's target, so block production recovers when hashrate
  leaves.
- A slow start: the block subsidy ramps up over the first 5,760 blocks
  (about two days). Early blocks pay almost nothing.
- Supply cap 12,500,000 OBB: 9.0M mined, 1.0M Bloch Genesis-3 carry-over
  (paid to the same keys as in GnB's genesis), 1.25M team and 1.25M founder,
  both locked by consensus (a one-year cliff, then 36 monthly tranches).
- No balance from the GnB chain. GnB keeps running separately.
- `obb1…` addresses. Existing `gnb1…` and `bloch1…` keys work, and a
  Bloch carry-over holder spends with the same keystore.
- PoCI finality: one frozen voter set per epoch, a strict two-thirds
  quorum, finality certificates, evidence against double votes, and no
  inactivity leak, so a network partition cannot finalize on both sides.
- Mining through the node's `getblocktemplate` header jobs and
  `submitblock`. There is no stratum server yet.

**What to know first**

- **No finality before height 3,600** (about 30 hours if blocks keep
  schedule, longer if the hashrate at launch is low). Until then, treat
  every block as provisional. After that, credit deposits at "finalized"
  (`getfinalityinfo`), not at a number of blocks.
- **The first block can take hours.** The launch difficulty is set for
  1 TH/s of kHeavyHash. Below that, stall relief lowers the target over
  time. Median times are in docs/MINING-ASIC.md §8.
- **No stratum endpoint tested on hardware, and no pool.** kHeavyHash
  ASICs speak Kaspa's stratum dialect. A bridge for it
  (`tools/obenblock-stratum`, OBIP-15, a draft) is in the tree and mines
  blocks with software clients on regtest; no ASIC has been connected to
  it. Bitcoin Stratum V1/V2 firmware does not work.
- **Witness shares are mined by nodes that run a witness key.** Nothing
  hands witness-share jobs to ASICs in this release.
- **Bloch anchors are advisory.** They raise alerts on a contradiction and
  never move a checkpoint.
- **Not tested on real ASIC hardware.** Compatibility with Kaspa-class
  ASICs is established at the hash-function level only (bit-exact against
  Kaspa's code).
- There is no exchange listing, price or return implied by this
  announcement.

**Mining**

There is no public mining endpoint. Run your own node and mine through
`getblocktemplate` header jobs and `submitblock`
(docs/OBENBLOCK-MINING.md). What works today and what is missing for
ASICs: docs/MINING-ASIC.md.

**Links**

- Site: https://obenblock.xyz
- Code: https://github.com/gnb-smh/ObenBlock
- Node guide: docs/LAUNCH.md
- Release notes: `[AT LAUNCH: release notes of the relaunch]`
- Issues: https://github.com/gnb-smh/ObenBlock/issues

---

## Short version (for a post with a character limit)

ObenBlock (OBB) mainnet is live. kHeavyHash PoW (Kaspa's function; no
stratum server yet, ASICs untested), PoCI finality from height 3,600,
12.5M cap, slow start.
Genesis `[AT LAUNCH: first 16 hex of GENESIS_HASH]…`: verify it from
several sources before you use it. Release and guide:
`[AT LAUNCH: GitHub release URL]`
