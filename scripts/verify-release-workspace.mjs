// Synthetic, seven-record qualification only. The PowerShell guest guard runs first.
// Never open the live SQLite file through SQLite, even with a read-only connection.
import { createHash } from 'node:crypto';
import { copyFileSync, constants, lstatSync, mkdtempSync, readFileSync, rmdirSync, unlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';

const sourceSha = 'e8271a8f0502537ad1986957a0aaa3ade44faf26b3269f5f025a07f7b5427e51';
const hash = bytes => createHash('sha256').update(bytes).digest('hex');
function requireCheck(condition, reason) {
  if (!condition) throw new Error(reason);
}

function regular(path, size) {
  const file = lstatSync(path);
  requireCheck(file.isFile() && file.nlink === 1 && file.size === size, 'Unexpected fixture file type or size');
  return readFileSync(path);
}

function checkEvidence(root, item, changed) {
  requireCheck(item?.sha256 === sourceSha && item.size === 69632 && item.integrity === 1, 'Expected verified fixture evidence');
  requireCheck(/^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/.test(item.id), 'Invalid evidence ID');
  const parts = item.managed_filename.split('/');
  requireCheck(parts.pop() === item.id + '.bin' &&
    (!parts.length || (parts.length === 1 && /^ws-[a-zA-Z0-9]{24}$/.test(parts[0]))), 'Invalid managed path');
  let path = root;
  for (const dir of ['evidence', ...parts]) {
    path = join(path, dir);
    requireCheck(lstatSync(path).isDirectory(), 'Unexpected evidence directory or link');
  }
  const file = join(path, item.id + '.bin');
  if (changed) {
    requireCheck(!lstatSync(file, { throwIfNoEntry: false }), 'Move the synthetic managed copy out of the guest workspace before restore');
  } else {
    requireCheck(hash(regular(file, item.size)) === sourceSha, 'Managed copy SHA-256 mismatch');
  }
}

// Fixed SQL. Compare stable forensic state across restore/restart/upgrade, excluding
// mutable custody timestamps, generated evidence directories and new audit actions.
function inspect(db, root, source, stage, schema) {
  const one = sql => db.prepare(sql).get();
  const count = sql => Object.values(one(sql))[0];
  const changed = stage === 'Changed';
  requireCheck(count('PRAGMA integrity_check(1)') === 'ok' && !one('PRAGMA foreign_key_check'), 'SQLite integrity or foreign key check failed');
  requireCheck(count('PRAGMA user_version') === schema &&
    count('SELECT count(*) FROM schema_migrations') === schema &&
    count('SELECT min(version) FROM schema_migrations') === 1 &&
    count('SELECT max(version) FROM schema_migrations') === schema, 'Schema history differs from the expected release');

  requireCheck(count('SELECT count(*) FROM events') === 7 && count('SELECT count(*) FROM import_jobs') === 2 &&
    count('SELECT count(*) FROM evtx_occurrences') === 14, 'Expected exactly two seven-record imports');
  const jobs = db.prepare("SELECT imported, duplicates FROM import_jobs WHERE status='completed' AND processed=7 AND failed=0 AND source_sha256=? ORDER BY imported").all(sourceSha);
  requireCheck(jobs.length === 2 && jobs[0].imported === 0 && jobs[0].duplicates === 7 &&
    jobs[1].imported === 7 && jobs[1].duplicates === 0, 'Missing import or duplicate provenance');
  let offset = 4608;
  for (let number = 1; number <= 7; number++) {
    const frame = db.prepare('SELECT e.raw, e.fields, r.frame, e.id FROM events e JOIN evtx_records r ON r.event_id=e.id WHERE e.record_number=?').get(number);
    const end = offset + source.readUInt32LE(offset + 4);
    requireCheck(frame && source.subarray(offset, end).equals(frame.frame), 'EVTX binary frame mismatch');
    requireCheck(db.prepare('SELECT count(*) AS n FROM evtx_occurrences WHERE event_id=? AND record_number=? AND file_offset=?').get(frame.id, number, offset).n === 2, 'Incorrect occurrence mapping');
    if (number === 1) {
      const fields = JSON.parse(frame.fields);
      requireCheck(fields.EventID === '4104' && fields.EventRecordID === '9007199254740993' &&
        frame.raw.includes('<EventRecordID>9007199254740993</EventRecordID>'), 'Lost XML or identifier precision');
    }
    offset = end;
  }
  requireCheck(count('SELECT count(*) FROM alerts') === 2 &&
    count('SELECT count(*) FROM alerts a JOIN rule_versions r ON a.rule_id=r.rule_id AND a.rule_version=r.version') === 2 &&
    count("SELECT count(*) FROM ioc_observations o JOIN iocs i ON i.id=o.ioc_id WHERE i.value='192.0.2.44'") === 7, 'Missing detection history or IOC observations');
  requireCheck(count('SELECT count(*) FROM investigations') === 1 && count('SELECT count(*) FROM investigation_events') === 1 &&
    count('SELECT count(*) FROM investigation_evidence') === 1 && count('SELECT count(*) FROM evidence') === 1 &&
    count("SELECT count(*) FROM investigation_notes WHERE text='P26 retained'") === 1 &&
    count('SELECT count(*) FROM investigation_notes') === (changed ? 2 : 1) &&
    count("SELECT count(*) FROM investigation_notes WHERE text='P26 rollback'") === Number(changed), 'Unexpected case, links or rollback marker');
  const item = one('SELECT id, size, sha256, managed_filename, integrity FROM evidence');
  checkEvidence(root, item, changed);
  const verifications = count("SELECT count(*) FROM evidence_custody WHERE operation='integrity_verified'");
  requireCheck(verifications >= 1 && count("SELECT count(*) FROM evidence_custody WHERE operation='imported'") === 1, 'Missing evidence custody');
  if (['Restored','Restarted','Uninstalled','Reinstalled','Reopened'].includes(stage)) {
    requireCheck(count("SELECT count(*) FROM audit_logs WHERE action='workspace_restore'") >= 1 && verifications >= 2, 'Missing full restore or renewed verification');
  }
  if (['Populated','Changed'].includes(stage)) {
    requireCheck(count("SELECT count(*) FROM audit_logs WHERE action='workspace_backup'") >= 1, 'Missing full backup audit entry');
  }

  const digest = createHash('sha256');
  for (const sql of [
    'SELECT id, timestamp, raw, fields, fingerprint, import_job_id FROM events ORDER BY id',
    'SELECT id, event_id, rule_id, rule_version, severity, status, created_at FROM alerts ORDER BY id',
    'SELECT i.id, i.kind, i.value, o.event_id, o.observed_at FROM ioc_observations o JOIN iocs i ON i.id=o.ioc_id ORDER BY i.id, o.event_id',
    'SELECT id, title, status FROM investigations',
    "SELECT id, investigation_id, text FROM investigation_notes WHERE text='P26 retained'",
    'SELECT investigation_id, event_id FROM investigation_events',
    'SELECT investigation_id, evidence_id FROM investigation_evidence',
  ]) {
    for (const row of db.prepare(sql).iterate()) digest.update(JSON.stringify(row)).update('\n');
  }
  return { schema, logicalSha256: digest.digest('hex'), verifications, managedCopyPresent: !changed };
}

export function verifyWorkspace(root, fixture, stage, schema) {
  const source = regular(fixture, 69632);
  requireCheck(hash(source) === sourceSha, 'Synthetic EVTX fixture hash mismatch');
  requireCheck(lstatSync(root).isDirectory(), 'Expected a non-linked workspace directory');
  const live = join(root, 'threattrace.db');
  const stat = lstatSync(live);
  requireCheck(stat.isFile() && stat.nlink === 1 && stat.size <= 64 * 1024 * 1024, 'Unexpected qualification database');
  for (const suffix of ['-wal','-journal']) {
    const journal = lstatSync(live + suffix, { throwIfNoEntry: false });
    requireCheck(!journal || (journal.isFile() && journal.size === 0), 'Pending journal. Close the app cleanly before checking');
  }
  const directory = mkdtempSync(join(tmpdir(), 'threattrace-observer-'));
  const copy = join(directory, 'snapshot.db');
  try {
    copyFileSync(live, copy, constants.COPYFILE_EXCL);
    const db = new DatabaseSync(copy, { readOnly: true, allowExtension: false });
    try {
      db.exec('PRAGMA trusted_schema=OFF; PRAGMA query_only=ON;');
      return inspect(db, root, source, stage, schema);
    } finally { db.close(); }
  } finally {
    for (const suffix of ['', '-shm', '-wal', '-journal']) {
      if (lstatSync(copy + suffix, { throwIfNoEntry: false })) unlinkSync(copy + suffix);
    }
    rmdirSync(directory);
  }
}

if (import.meta.main) {
  if (process.platform !== 'win32' || process.argv[2] !== '--offline-guest') throw new Error('Use Test-InteractiveRelease.ps1 in the isolated guest.');
  const [, , , root, fixture, stage, schema] = process.argv;
  console.log(JSON.stringify(verifyWorkspace(root, fixture, stage, Number(schema))));
}
