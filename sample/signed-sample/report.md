# CAIN-A75-026 Signed Deliverable Pack

**Verdict:** VERIFIED

> Recomputes a WORM export: a named human operator and retention, records chained from a domain genesis with recomputed digests, a matching manifest root and count, and a verification section with an empty tamper list.

| # | Verdict | Records | First seq | Last seq | Root | Retention until | Legal hold | Failed checks |
|---|---|---|---|---|---|---|---|---|
| 0 | SOUND | 5 | 1 | 5 | 0bb6897e72c8c5cf… | 100000.0 | True |  |

## What this proves and what it does not
- Proves: the export names a human operator, a format, a creation time and a later retention time; every record is numbered contiguously, uniquely identified and non-decreasing in time; every record digest and previous-record link recomputes; the manifest count, first/last sequence and root match; and the verification section reports the same root with no tampering.
- Does not prove: that the storage system never held another record, that the subject behind a digest is true, or that retention was enforced by the storage layer. It is an export-record review: the package changed or it did not.
- Verify offline: `python3 verify_offline.py run.json --pinned-key 5ajg7V/B9rXGFsgBDRQAyxHHkHQeVvx5jHGeV3jTUIg=`
