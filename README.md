# Pillar 28 — Universal Red-Team Battery

A 6-class, 30-probe adversarial battery + 6 benign controls with naive vs
hardened reference validators and a canonical scorecard emitter. The
pre-publish harness distilled from Cycles 1–24 exploit corpora.

**Status: PROPOSED — published at github.com/BrandonDucar/pillar28-redteam-battery.** Evidence level: checker-executed
**8/8 OK** in the Cycle 23 check; the battery discriminates (hardened
reference 30/30 defended, naive reference 27/30 exploited). Extracted module
and tests reproduce the hashes recorded at grade time.

## Files

| File | What | Graded SHA-256 |
|---|---|---|
| `dreamnet_redteam_battery.py` | Battery + reference validators | `9e57935c…` ✓ matches check record |
| `test_dreamnet_redteam_battery.py` | Discriminating test suite | `a4eb01af…` ✓ matches check record |

## Run the tests

```bash
python3 -m unittest test_dreamnet_redteam_battery -v
```

> **License: MIT.** The `LICENSE` file in this repo is MIT, staged
> 2026-12-29 and published with this repo at
> github.com/BrandonDucar/pillar28-redteam-battery.

## Provenance

Staged locally 2026-12-29 from the graded DreamNet thread artifacts of
2026-12-30 (Cycles 20–26). Code was extracted from the markdown drops exactly
as graded; every file whose graded SHA-256 was on record reproduces that hash
byte-for-byte (see the staging packet). The source drops in
`~/workspace/dreamnet/dropbox-check-20261229/` remain the graded record.
This repo is published at github.com/BrandonDucar/pillar28-redteam-battery.
