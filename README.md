# ics-ledger

**A signed, hash-chained record of every change CISA makes to its OT/ICS security advisories (ICSA, TLP:WHITE) — the sister ledger to [kev-ledger](https://github.com/StillOSdev/kev-ledger).**

CISA publishes ICS/OT advisories once and then quietly revises them: CVSS scores move, affected product lists grow or shrink, remediation text changes, CVEs get added or dropped from an advisory after it is "final." Nothing alerts a reader to that. This repo rebuilds every change from the public git history of [cisagov/CSAF](https://github.com/cisagov/CSAF) (`csaf_files/OT/white`), signs each one, chains them so none can be removed or reordered, and keeps going every hour. It also flags, at the moment each change is recorded, whether any of the advisory's CVEs are on CISA's own [Known Exploited Vulnerabilities catalog](https://github.com/cisagov/kev-data).

## What the record shows (git activity since 2025-01-01)

Every number below is recomputed from `record/ledger.jsonl` by `node index.cjs findings`, and CI fails if the committed `record/findings.json` disagrees.

| | |
|---|---|
| ledger rows | **2,172** |
| distinct advisories touched | 1,779 |
| first-sighting events | 1,793, of which **1,122 were already on a revision history before this window** (see Limits) — leaving **671** genuinely new publications recorded in-window |
| advisories revised after their first sighting | 225 (375 revision events total) |
| advisories removed from the feed | 4 |
| CVSS base-score changes recorded | 469 (**18 raised severity, 16 lowered**) |
| median days from first sighting to first revision | **63** |
| advisories tagged Energy sector | 501 |
| advisories tagged Water and Wastewater Systems | 48 |
| advisories carrying a CVE that is also on KEV | 65 (101 CVE references; list in `record/findings.json`) |

## A number that will not match a snapshot count, and why

CISA's own sanity-check snapshot for 2025+2026-numbered advisories (`icsa-25-*`/`icsa-26-*` + `icsma-25-*`/`icsma-26-*` files currently on disk) is **992**. This ledger's numbers above do not match that, and they are not supposed to — the two are different measurements:

- The snapshot counts files whose **advisory ID** carries a 2025 or 2026 year prefix, right now.
- This ledger replays **every git commit** that touched `csaf_files/OT/white` from 2025-01-01 forward, as the build spec requires, and records what changed — regardless of which year the advisory ID itself was born in. One real commit in this window (`2a6e014f...`, 2025-07-02, "2010-2016 CSAFs") backfilled hundreds of 2010-2016-vintage advisories into CISA's git mirror; those show up here as first-sighting rows with `pre_existing_before_window: true` because their own `revision_history` already had more than one entry, not as new publications. ICSMA (medical-device) advisories are out of scope entirely — this ledger is ICSA only, per spec.

So 1,779 distinct advisories touched is larger than 992 because it includes real revision activity on pre-2025 advisories; 671 genuine first-sightings is smaller than 992 because it excludes everything backfilled or pre-existing. Both the row-level data and the method are in `index.cjs`; nothing here was adjusted to land near 992.

## Use it

```
git clone https://github.com/cisagov/CSAF
git clone https://github.com/cisagov/kev-data
node index.cjs verify              # every signature + the chain
node index.cjs findings            # the table above, recomputed
node index.cjs selftest            # proves an edited, deleted or foreign-signed row is rejected
```

**Alerts:** subscribe to [`record/feed.xml`](record/feed.xml) (Atom) for severity-raising revisions, new KEV flags, and removals. Each entry links to the exact CISA commit.

**Every row** carries the CISA commit (`source_commit`) it came from and the advisory's file path, so any line can be checked with `git -C CSAF show <commit>:<path>`.

## How it works

- `changes()` walks every commit touching `csaf_files/OT/white/<year>/icsa-*.json`, parses the CSAF document, and extracts per-CVE CVSS score/severity, affected product IDs, and remediation text, plus the advisory-level sector tags and product list.
- The first time an advisory's file is seen in the replay window it is recorded as `published`, carrying a full snapshot and a `pre_existing_before_window` flag (true when the document's own `revision_history` already had more than one entry — i.e. this is not really advisory day one, just the first time this ledger saw it). Every later touch is diffed against the last-known snapshot and recorded as `revised` with exactly what changed: CVEs added/removed, CVSS changes, remediation text changes, product-list changes, sector changes, and the KEV cross-reference delta. A commit that touches the file but changes nothing semantically (a reformat, a mirror backfill with identical content) emits no row.
- The KEV flag is baked in **at collection time** from a snapshot of `cisagov/kev-data`'s `known_exploited_vulnerabilities.json` — it reflects the KEV catalog as of the hour this ledger ran, not as of the advisory's own commit date (CISA's CSAF mirror does not let us replay historical KEV state). See Limits.
- Each change becomes a row whose digest covers its content and the previous row's digest, signed with ed25519. The public key is `record/signing-key.pub`.
- `verify` on an empty ledger returns `NO_INPUT`, not a pass. The self-test includes the cases that must fail: a one-field edit, a deleted row, and a row signed by another key.
- Standard library only. No dependencies to audit.

## Limits

- The source is CISA's public GitHub mirror of `csaf_files/OT/white`, replayed only from 2025-01-01 forward. An advisory's real publication date can be (and often is) years earlier than its first appearance in this ledger — check `pre_existing_before_window` and `initial_release_date` before calling a row a "publication."
- The git commit date is when CISA's mirror recorded the change, not necessarily when CISA made the decision internally (same limit kev-ledger documents for its own source).
- The KEV cross-reference (`kev_cves`) is a snapshot at collection time, not a historical replay — an advisory's KEV flag here reflects whichever hourly `collect` run wrote that row, not the KEV catalog state on the advisory's own revision date.
- "Affected product list" is the full set of distinct product names in the advisory's `product_tree`, not scoped per-CVE; a CVE-specific product mapping is in each CVE's own `product_ids`, which point at `CSAFPID-*` identifiers internal to that one advisory's document.
- ICSMA (medical-device) advisories are out of scope. Only `icsa-<year>-<seq>-<rev>.json` files under `csaf_files/OT/white` are read.

## License

MIT. Built by [Marcus Still](https://github.com/StillOSdev), info@stillosdigitalholdings.com.
