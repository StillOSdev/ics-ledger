#!/usr/bin/env node
'use strict';
/*
 * ics-ledger: a signed, hash-chained record of every change CISA makes to its
 * OT/ICS security advisories (TLP:WHITE), including the silent revisions.
 *
 *   node index.cjs init                     create the ed25519 signing key (once)
 *   node index.cjs collect <csaf-src> <kev-src>   pull both clones, append new changes
 *   node index.cjs verify                   check every signature and the chain
 *   node index.cjs findings                 recompute the headline numbers
 *   node index.cjs feed                     write record/feed.xml (Atom) of the changes that matter
 *   node index.cjs selftest                 prove tampering and empty input are rejected
 *
 * Standard library only. Source of truth: the public git history of
 * https://github.com/cisagov/CSAF (branch develop, path csaf_files/OT/white),
 * so every row names the CISA commit it came from and can be re-derived with
 * one `git show`. The actively-exploited flag is baked in at collection time
 * from a snapshot of https://github.com/cisagov/kev-data's
 * known_exploited_vulnerabilities.json - see Limits in README.md.
 */
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { execFileSync } = require('node:child_process');

const DIR = __dirname;
const LEDGER = path.join(DIR, 'record', 'ledger.jsonl');
const STATE = path.join(DIR, 'record', 'state.json');
const FEED = path.join(DIR, 'record', 'feed.xml');
const KEYFILE = path.join(DIR, 'record', 'signing-key.pem');
const PUBFILE = path.join(DIR, 'record', 'signing-key.pub');
const GENESIS = '0'.repeat(64);
const WINDOW_START = '2025-01-01T00:00:00Z';
const ADVISORY_RE = /^csaf_files\/OT\/white\/\d{4}\/icsa-\d+-\d+-\d+\.json$/i;
const KEV_FILE = 'known_exploited_vulnerabilities.json';

const die = (m) => { console.error(m); process.exit(1); };
const canonical = (v) => {
  if (Array.isArray(v)) return v.map(canonical);
  if (v && typeof v === 'object') { const o = {}; for (const k of Object.keys(v).sort()) o[k] = canonical(v[k]); return o; }
  return v;
};
const ser = (v) => JSON.stringify(canonical(v));
const sha256 = (s) => crypto.createHash('sha256').update(s).digest('hex');
const rowDigest = (row) => { const { digest, signature, ...content } = row; void digest; void signature; return sha256(ser(content)); };

/* ── keys ── */
function initKey() {
  if (fs.existsSync(KEYFILE)) die('signing key exists - refusing to overwrite');
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
  fs.mkdirSync(path.dirname(KEYFILE), { recursive: true });
  fs.writeFileSync(KEYFILE, privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
  fs.writeFileSync(PUBFILE, publicKey.export({ type: 'spki', format: 'pem' }));
  console.log('key created; publish', path.relative(DIR, PUBFILE));
}

/* ── ledger ── */
function readLedger(file = LEDGER) {
  if (!fs.existsSync(file)) return [];
  return fs.readFileSync(file, 'utf8').split('\n').filter(Boolean).map((l, i) => {
    try { return JSON.parse(l); } catch (e) { return die(`ledger line ${i + 1} is not JSON`); }
  });
}
function appendRows(contents, key, file = LEDGER) {
  const rows = readLedger(file);
  let prev = rows.length ? rows[rows.length - 1].digest : GENESIS;
  const buf = [];
  for (const c of contents) {
    const content = { prev, ...c };
    const digest = sha256(ser(content));
    buf.push(JSON.stringify({ ...content, digest, signature: crypto.sign(null, Buffer.from(digest, 'hex'), key).toString('base64') }));
    prev = digest;
  }
  if (buf.length) fs.appendFileSync(file, buf.join('\n') + '\n');
  return buf.length;
}
function verify(file = LEDGER, pubFile = PUBFILE) {
  const rows = readLedger(file);
  if (!rows.length) return { ok: false, rows: 0, errors: ['NO_INPUT: empty or absent ledger is not a clean verification'] };
  const pub = crypto.createPublicKey(fs.readFileSync(pubFile));
  const errors = [];
  let prev = GENESIS;
  rows.forEach((row, i) => {
    if (row.prev !== prev) errors.push(`row ${i + 1}: chain break (removed, reordered or inserted row)`);
    const d = rowDigest(row);
    if (d !== row.digest) errors.push(`row ${i + 1}: content altered after signing`);
    let sigOk = false;
    try { sigOk = crypto.verify(null, Buffer.from(d, 'hex'), pub, Buffer.from(String(row.signature), 'base64')); } catch (e) { sigOk = false; }
    if (!sigOk) errors.push(`row ${i + 1}: bad signature`);
    prev = row.digest;
  });
  return { ok: errors.length === 0, rows: rows.length, head: prev, errors: errors.slice(0, 20) };
}

/* ── CSAF document extraction ── */
function advisoryId(doc, fallback) { return (doc && doc.document && doc.document.tracking && doc.document.tracking.id) || fallback; }
function sectorsOf(doc) {
  const notes = (doc && doc.document && doc.document.notes) || [];
  const n = notes.find((x) => /critical infrastructure sectors/i.test(x.title || ''));
  if (!n || !n.text) return [];
  return n.text.split(',').map((s) => s.trim()).filter(Boolean).sort();
}
function productNames(doc) {
  const names = new Set();
  const walk = (node) => {
    if (!node) return;
    if (node.product && node.product.name) names.add(node.product.name);
    for (const b of node.branches || []) walk(b);
  };
  const tree = doc && doc.product_tree;
  for (const b of (tree && tree.branches) || []) walk(b);
  return [...names].sort();
}
function cvssOf(v) {
  const s = v.scores && v.scores[0] && (v.scores[0].cvss_v3 || v.scores[0].cvss_v2);
  return { baseScore: s && typeof s.baseScore === 'number' ? s.baseScore : null, baseSeverity: (s && s.baseSeverity) || null };
}
function remediationOf(v) {
  const r = (v.remediations || []).slice().sort((a, b) => String(a.category).localeCompare(String(b.category)));
  return r.map((x) => `${x.category}: ${x.details || ''}`).join(' | ') || null;
}
function productIdsOf(v) {
  const ps = v.product_status || {};
  const ids = new Set();
  for (const k of ['known_affected', 'fixed', 'first_affected', 'last_affected', 'under_investigation']) for (const id of ps[k] || []) ids.add(id);
  return [...ids].sort();
}
function cvesOf(doc) {
  const out = {};
  for (const v of doc.vulnerabilities || []) {
    if (!v.cve) continue;
    const { baseScore, baseSeverity } = cvssOf(v);
    out[v.cve] = { baseScore, baseSeverity, product_ids: productIdsOf(v), remediation: remediationOf(v) };
  }
  return out;
}
function snapshot(doc, kevSet) {
  const cves = cvesOf(doc);
  const kev_cves = Object.keys(cves).filter((c) => kevSet.has(c)).sort();
  const t = (doc && doc.document && doc.document.tracking) || {};
  return {
    advisory_id: advisoryId(doc, null),
    revision: t.version || null,
    revision_history_len: Array.isArray(t.revision_history) ? t.revision_history.length : null,
    initial_release_date: t.initial_release_date || null,
    current_release_date: t.current_release_date || null,
    sectors: sectorsOf(doc),
    products: productNames(doc),
    cves,
    kev_cves,
  };
}

/* ── diff a revision against the previously known snapshot ── */
function diffAdvisory(prevSnap, nextSnap) {
  const prevCves = prevSnap.cves, nextCves = nextSnap.cves;
  const cves_added = Object.keys(nextCves).filter((c) => !(c in prevCves)).sort();
  const cves_removed = Object.keys(prevCves).filter((c) => !(c in nextCves)).sort();
  const cvss_changes = [];
  const remediation_changes = [];
  for (const c of Object.keys(nextCves)) {
    if (!(c in prevCves)) continue;
    const a = prevCves[c], b = nextCves[c];
    if (a.baseScore !== b.baseScore || a.baseSeverity !== b.baseSeverity) {
      cvss_changes.push({ cve: c, from: { baseScore: a.baseScore, baseSeverity: a.baseSeverity }, to: { baseScore: b.baseScore, baseSeverity: b.baseSeverity } });
    }
    if ((a.remediation || null) !== (b.remediation || null)) remediation_changes.push({ cve: c, from: a.remediation, to: b.remediation });
  }
  const product_changes = ser(prevSnap.products) === ser(nextSnap.products) ? null : { from: prevSnap.products, to: nextSnap.products };
  const sector_changes = ser(prevSnap.sectors) === ser(nextSnap.sectors) ? null : { from: prevSnap.sectors, to: nextSnap.sectors };
  const kev_changes = ser(prevSnap.kev_cves) === ser(nextSnap.kev_cves) ? null : { from: prevSnap.kev_cves, to: nextSnap.kev_cves };
  const changed = cves_added.length || cves_removed.length || cvss_changes.length || remediation_changes.length || product_changes || sector_changes || kev_changes;
  if (!changed) return null;
  return { cves_added, cves_removed, cvss_changes, remediation_changes, product_changes, sector_changes, kev_changes };
}

/* ── walk CISA's git history into advisory events ── */
function kevSetFrom(kevSrc) {
  const set = new Set();
  try {
    const doc = JSON.parse(fs.readFileSync(path.join(kevSrc, KEV_FILE), 'utf8'));
    for (const v of doc.vulnerabilities || []) if (v && v.cveID) set.add(v.cveID);
  } catch (e) { /* missing/unreadable KEV snapshot: proceed with an empty set, never fabricate a flag */ }
  return set;
}
function loadDoc(git, sha, file) {
  try { return JSON.parse(git('show', `${sha}:${file}`)); } catch (e) { return null; }
}
function changes(csafSrc, kevSrc, afterSha) {
  if (!csafSrc) die('usage: node index.cjs collect <path-to-cisagov/CSAF clone> <path-to-cisagov/kev-data clone>');
  const git = (...a) => execFileSync('git', ['-C', csafSrc, ...a], { maxBuffer: 1 << 29 }).toString();
  const raw = git('log', '--reverse', '--name-status', '--format=COMMIT\t%H\t%cI', '--', 'csaf_files/OT/white');
  const commits = [];
  let cur = null;
  for (const line of raw.split('\n')) {
    if (line.startsWith('COMMIT\t')) { const [, sha, at] = line.split('\t'); cur = { sha, at, files: [] }; commits.push(cur); }
    else if (line.trim() && cur) { const [status, ...rest] = line.split('\t'); const f = rest[rest.length - 1]; if (status && f) cur.files.push({ status: status[0], path: f }); }
  }
  let start = 0;
  if (afterSha) {
    const idx = commits.findIndex((c) => c.sha === afterSha);
    if (idx < 0) die('state commit not found in source history');
    start = idx + 1;
  } else {
    start = commits.findIndex((c) => c.at >= WINDOW_START);
    if (start < 0) start = commits.length;
  }
  const kevSet = kevSetFrom(kevSrc);
  const fileLastSha = {};
  const out = [];
  let last = afterSha || null;
  for (const c of commits.slice(start)) {
    for (const f of c.files) {
      if (!ADVISORY_RE.test(f.path)) continue;
      const meta = { source_commit: c.sha, committed_at: c.at, path: f.path };
      if (f.status === 'D') {
        const prevSha = fileLastSha[f.path];
        if (prevSha) {
          const prevDoc = loadDoc(git, prevSha, f.path);
          if (prevDoc) { const prevSnap = snapshot(prevDoc, kevSet); out.push({ ...meta, event: 'removed', advisory_id: prevSnap.advisory_id, sectors: prevSnap.sectors, cves: Object.keys(prevSnap.cves).sort() }); }
        }
        delete fileLastSha[f.path];
        continue;
      }
      const doc = loadDoc(git, c.sha, f.path);
      if (!doc) continue; // an unparseable upstream file is skipped, never read as "everything removed"
      const nextSnap = snapshot(doc, kevSet);
      const prevSha = fileLastSha[f.path];
      const prevDoc = prevSha ? loadDoc(git, prevSha, f.path) : null;
      if (!prevDoc) {
        out.push({ ...meta, event: 'published', pre_existing_before_window: (nextSnap.revision_history_len || 1) > 1, ...nextSnap });
      } else {
        const prevSnap = snapshot(prevDoc, kevSet);
        const d = diffAdvisory(prevSnap, nextSnap);
        if (d) out.push({ ...meta, event: 'revised', advisory_id: nextSnap.advisory_id, revision: nextSnap.revision, sectors: nextSnap.sectors, kev_cves: nextSnap.kev_cves, ...d });
      }
      fileLastSha[f.path] = c.sha;
    }
    last = c.sha;
  }
  return { events: out, last };
}

function collect(csafSrc, kevSrc) {
  for (const [name, src] of [['csaf-src', csafSrc], ['kev-src', kevSrc]]) {
    if (!src) die('usage: node index.cjs collect <path-to-cisagov/CSAF clone> <path-to-cisagov/kev-data clone>');
    try { execFileSync('git', ['-C', src, 'pull', '-q', '--ff-only'], { stdio: 'ignore' }); } catch (e) { /* offline: replay/flag what we have */ }
  }
  if (!fs.existsSync(KEYFILE)) die('no signing key - run: node index.cjs init');
  const key = crypto.createPrivateKey(fs.readFileSync(KEYFILE));
  const st = fs.existsSync(STATE) ? JSON.parse(fs.readFileSync(STATE, 'utf8')) : {};
  const { events, last } = changes(csafSrc, kevSrc, st.last_source_commit || null);
  const n = appendRows(events, key);
  if (last) fs.writeFileSync(STATE, JSON.stringify({ last_source_commit: last, updated_at: new Date().toISOString() }, null, 1) + '\n');
  return { appended: n, last_source_commit: last };
}

/* ── findings: every headline number, recomputed from the ledger ── */
function findings(rows = readLedger()) {
  const ev = rows;
  const published = ev.filter((e) => e.event === 'published');
  const revised = ev.filter((e) => e.event === 'revised');
  const removed = ev.filter((e) => e.event === 'removed');
  const advisoryIds = new Set(ev.map((e) => e.advisory_id).filter(Boolean));
  const revisedAdvisories = new Set(revised.map((e) => e.advisory_id));

  let raised = 0, lowered = 0, cvssChanges = 0, cvesAdded = 0, cvesRemoved = 0;
  for (const r of revised) {
    cvesAdded += (r.cves_added || []).length;
    cvesRemoved += (r.cves_removed || []).length;
    for (const c of r.cvss_changes || []) {
      cvssChanges++;
      if (typeof c.from.baseScore === 'number' && typeof c.to.baseScore === 'number') {
        if (c.to.baseScore > c.from.baseScore) raised++;
        else if (c.to.baseScore < c.from.baseScore) lowered++;
      }
    }
  }

  const firstRevisionLag = [];
  const firstPublished = {}, firstRevised = {};
  for (const e of ev) {
    if (e.event === 'published' && !(e.advisory_id in firstPublished)) firstPublished[e.advisory_id] = e.committed_at;
    if (e.event === 'revised' && !(e.advisory_id in firstRevised)) firstRevised[e.advisory_id] = e.committed_at;
  }
  for (const id of Object.keys(firstRevised)) {
    if (firstPublished[id]) firstRevisionLag.push((Date.parse(firstRevised[id]) - Date.parse(firstPublished[id])) / 864e5);
  }
  firstRevisionLag.sort((a, b) => a - b);
  const median = firstRevisionLag.length ? firstRevisionLag[Math.floor(firstRevisionLag.length / 2)] : null;

  const latestSectors = {};
  for (const e of ev) {
    if (e.event === 'published') latestSectors[e.advisory_id] = e.sectors || [];
    else if (e.event === 'revised' && e.sector_changes) latestSectors[e.advisory_id] = e.sector_changes.to;
    else if (e.event === 'revised' && e.sectors) latestSectors[e.advisory_id] = e.sectors;
  }
  const sectorCount = (name) => Object.values(latestSectors).filter((s) => Array.isArray(s) && s.includes(name)).length;

  const kevByAdvisory = {};
  for (const e of ev) {
    const set = kevByAdvisory[e.advisory_id] || (kevByAdvisory[e.advisory_id] = new Set());
    for (const c of e.kev_cves || []) set.add(c);
  }
  const kevList = Object.entries(kevByAdvisory).filter(([, s]) => s.size).map(([id, s]) => ({ advisory_id: id, cves: [...s].sort() })).sort((a, b) => a.advisory_id.localeCompare(b.advisory_id));

  const first = ev.length ? ev[0].committed_at : null, last = ev.length ? ev[ev.length - 1].committed_at : null;
  return {
    window: { first_change: first, last_change: last, replay_start: WINDOW_START },
    rows: ev.length,
    advisories_total: advisoryIds.size,
    advisories_published: published.length,
    advisories_published_pre_existing_before_window: published.filter((e) => e.pre_existing_before_window).length,
    advisories_revised_after_publication: revisedAdvisories.size,
    revision_events: revised.length,
    advisories_removed: removed.length,
    cvss_changes: { total: cvssChanges, raised_severity: raised, lowered_severity: lowered },
    cves_added: cvesAdded,
    cves_removed: cvesRemoved,
    median_days_publication_to_first_revision: median === null ? null : Math.round(median),
    sectors: { Energy: sectorCount('Energy'), 'Water and Wastewater Systems': sectorCount('Water and Wastewater Systems') },
    kev: { advisories_with_kev_cves: kevList.length, list: kevList },
  };
}

/* ── Atom feed: raised-severity revisions, new KEV flags, removals ── */
function feed(rows = readLedger(), file = FEED) {
  const esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
  const notable = [];
  for (const e of rows) {
    if (e.event === 'removed') notable.push({ e, title: `${e.advisory_id} removed from the OT/ICS advisory feed` });
    else if (e.event === 'revised') {
      const raised = (e.cvss_changes || []).filter((c) => typeof c.from.baseScore === 'number' && typeof c.to.baseScore === 'number' && c.to.baseScore > c.from.baseScore);
      for (const c of raised) notable.push({ e, title: `${e.advisory_id} ${c.cve} severity raised ${c.from.baseScore} -> ${c.to.baseScore}` });
      if (e.kev_changes && (e.kev_changes.to || []).length > (e.kev_changes.from || []).length) notable.push({ e, title: `${e.advisory_id} now carries a KEV-listed CVE` });
    }
  }
  const pick = notable.slice(-100).reverse();
  const updated = pick.length ? new Date(pick[0].e.committed_at).toISOString() : new Date(0).toISOString();
  const entries = pick.map(({ e, title }) => `<entry><id>urn:ics-ledger:${e.digest}</id><title>${esc(title)}</title><updated>${new Date(e.committed_at).toISOString()}</updated><link href="https://github.com/cisagov/CSAF/commit/${esc(e.source_commit)}"/><summary>${esc(`Signed ledger row ${e.digest.slice(0, 16)}.`)}</summary></entry>`).join('\n');
  fs.writeFileSync(file, `<?xml version="1.0" encoding="utf-8"?>\n<feed xmlns="http://www.w3.org/2005/Atom"><title>ics-ledger: silent changes to CISA OT/ICS advisories</title><id>urn:ics-ledger:feed</id><updated>${updated}</updated>\n${entries}\n</feed>\n`);
  return pick.length;
}

/* ── selftest: the case that must fail is part of the test ── */
function selftest() {
  const tmp = fs.mkdtempSync(path.join(require('node:os').tmpdir(), 'ics-'));
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
  const pubf = path.join(tmp, 'k.pub'); fs.writeFileSync(pubf, publicKey.export({ type: 'spki', format: 'pem' }));
  const led = path.join(tmp, 'l.jsonl');
  let pass = 0, fail = 0; const t = (n, c) => { if (c) pass++; else { fail++; console.log('FAIL', n); } };
  t('empty ledger is NO_INPUT, not clean', !verify(led, pubf).ok && /NO_INPUT/.test(verify(led, pubf).errors[0]));
  appendRows([
    { event: 'published', advisory_id: 'ICSA-25-999-01', pre_existing_before_window: false, sectors: ['Energy'], products: ['Widget 1'], cves: { 'CVE-2025-0001': { baseScore: 5.0, baseSeverity: 'MEDIUM', product_ids: ['P1'], remediation: 'vendor_fix: update' } }, kev_cves: [], committed_at: '2025-01-05T00:00:00Z' },
    { event: 'revised', advisory_id: 'ICSA-25-999-01', revision: '2.0.0', sectors: ['Energy'], cves_added: [], cves_removed: [], cvss_changes: [{ cve: 'CVE-2025-0001', from: { baseScore: 5.0, baseSeverity: 'MEDIUM' }, to: { baseScore: 9.8, baseSeverity: 'CRITICAL' } }], remediation_changes: [], product_changes: null, sector_changes: null, kev_changes: { from: [], to: ['CVE-2025-0001'] }, kev_cves: ['CVE-2025-0001'], committed_at: '2025-03-05T00:00:00Z' },
    { event: 'removed', advisory_id: 'ICSA-25-998-01', sectors: ['Water and Wastewater Systems'], cves: ['CVE-2025-0002'], committed_at: '2025-04-01T00:00:00Z' },
  ], privateKey, led);
  t('honest ledger verifies', verify(led, pubf).ok);
  const lines = fs.readFileSync(led, 'utf8').split('\n').filter(Boolean);
  const edit = JSON.parse(lines[1]); edit.cvss_changes[0].to.baseScore = 5.0; fs.writeFileSync(led + '.a', [lines[0], JSON.stringify(edit), lines[2]].join('\n') + '\n');
  t('a one-field edit is rejected', !verify(led + '.a', pubf).ok);
  fs.writeFileSync(led + '.b', [lines[0], lines[2]].join('\n') + '\n');
  t('a deleted row is rejected', !verify(led + '.b', pubf).ok);
  const other = crypto.generateKeyPairSync('ed25519'); const r = JSON.parse(lines[2]);
  r.signature = crypto.sign(null, Buffer.from(r.digest, 'hex'), other.privateKey).toString('base64');
  fs.writeFileSync(led + '.c', [lines[0], lines[1], JSON.stringify(r)].join('\n') + '\n');
  t('a row signed by another key is rejected', !verify(led + '.c', pubf).ok);
  const f = findings(readLedger(led));
  t('findings counts the publish + revision', f.advisories_published === 1 && f.advisories_revised_after_publication === 1);
  t('findings counts the raised severity', f.cvss_changes.raised_severity === 1 && f.cvss_changes.lowered_severity === 0);
  t('findings counts the removal and sectors', f.advisories_removed === 1 && f.sectors.Energy === 1 && f.sectors['Water and Wastewater Systems'] === 0);
  t('findings lists the KEV-flagged advisory', f.kev.advisories_with_kev_cves === 1 && f.kev.list[0].advisory_id === 'ICSA-25-999-01');
  console.log(`selftest: ${pass} passed, ${fail} failed`);
  return fail === 0;
}

module.exports = { verify, findings, changes, appendRows, readLedger, feed, rowDigest };

if (require.main === module) {
  const [cmd, a1, a2] = process.argv.slice(2);
  if (cmd === 'init') initKey();
  else if (cmd === 'collect') { const r = collect(a1, a2); const nf = feed(); console.log(JSON.stringify({ ...r, feed_entries: nf })); }
  else if (cmd === 'verify') { const r = verify(); console.log(JSON.stringify(r, null, 1)); process.exit(r.ok ? 0 : 1); }
  else if (cmd === 'findings') console.log(JSON.stringify(findings(), null, 1));
  else if (cmd === 'feed') console.log('feed entries:', feed());
  else if (cmd === 'selftest') process.exit(selftest() ? 0 : 1);
  else { console.log('usage: node index.cjs init|collect <csaf-src> <kev-src>|verify|findings|feed|selftest'); process.exit(2); }
}
