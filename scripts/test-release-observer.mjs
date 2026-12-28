// Checker tests only. Synthetic SQL rows exercise the observer independently of
// the production importer. These results never count as installed-app runs.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';
import { verifyWorkspace } from './verify-release-workspace.mjs';

const source = new URL('../test-data/sample-events.evtx', import.meta.url);
const migrations = new URL('../src-tauri/migrations/', import.meta.url);
const bytes = readFileSync(source);
const sha = createHash('sha256').update(bytes).digest('hex');
const id = '00000000-0000-4000-8000-000000000001';
const file = id + '.bin';
function fixture(t) {
  const dir = mkdtempSync(join(tmpdir(), 'threattrace-release-test-'));
  t.after(() => rmSync(dir, { force: true, recursive: true }));
  const evidence = join(dir, 'evidence');
  mkdirSync(evidence);
  writeFileSync(join(evidence, file), bytes);
  const path = join(dir, 'threattrace.db');
  const change = fn => {
    const db = new DatabaseSync(path);
    try { fn(db); } finally { db.close(); }
  };
  change(db => {
    for (const migration of readdirSync(migrations).filter(f => f.endsWith('.sql')).sort()) {
      db.exec(readFileSync(new URL(migration, migrations), 'utf8'));
    }
    db.exec("INSERT INTO detection_rules VALUES('r','test',1,'high',98,1,'{}',7,2,0,0);" +
      "INSERT INTO rule_versions VALUES('r',1,'{}',0);" +
      "INSERT INTO iocs VALUES(1,'ip','192.0.2.44','unknown','',30,'[]',0,0,0);");
    const job = db.prepare("INSERT INTO import_jobs(id,name,format,status,processed,imported,duplicates,total_bytes,started_at,source_sha256) VALUES(?,'test','evtx','completed',7,?,?,69632,0,?)");
    job.run('first', 7, 0, sha);
    job.run('second', 0, 7, sha);
    let offset = 4608;
    for (let n = 1; n <= 7; n++) {
      const end = offset + bytes.readUInt32LE(offset + 4);
      const record = String(9007199254740992n + BigInt(n));
      db.prepare("INSERT INTO events(id,ingested_at,severity,source,message,raw,fields,fingerprint,record_number,import_job_id) VALUES(?,0,'info','synthetic','test',?,?,'test',?,'first')")
        .run(n, '<EventRecordID>' + record + '</EventRecordID>', JSON.stringify({ EventID:'4104', EventRecordID:record }), n);
      db.prepare("INSERT INTO evtx_records VALUES(?,?,'test')").run(n, bytes.subarray(offset,end));
      for (const job of ['first','second']) db.prepare('INSERT INTO evtx_occurrences VALUES(?,?,?,?)').run(job,n,n,offset);
      if (n <= 2) db.prepare("INSERT INTO alerts(event_id,rule_id,rule_version,title,description,severity,confidence,evidence_event_ids,created_at) VALUES(?,'r',1,'test','','high',98,'[]',0)").run(n);
      db.prepare('INSERT INTO ioc_observations VALUES(1,?,0)').run(n);
      offset = end;
    }
    db.exec("INSERT INTO investigations VALUES('c','synthetic','','low','new','','[]','','','',0,0);" +
      "INSERT INTO investigation_notes VALUES('n','c','test','P26 retained',0);" +
      "INSERT INTO investigation_events VALUES('c',1,0);" +
      "INSERT INTO audit_logs VALUES(1,0,'workspace_backup','database','id','{}');");
    db.prepare("INSERT INTO evidence VALUES(?,'sample-events.evtx',69632,?,?,0,'','',0,1)").run(id,sha,file);
    db.prepare("INSERT INTO investigation_evidence VALUES('c',?,0)").run(id);
    db.prepare("INSERT INTO evidence_custody VALUES('a',?,0,'test','imported',''),('b',?,0,'test','integrity_verified','')").run(id,id);
  });
  return { dir, evidence, change, check: (stage = 'Populated') => verifyWorkspace(dir, source, stage, 9) };
}

test('observes the retained case and a relocated, reverified managed copy after a full rollback', t => {
  const { dir, evidence, change, check } = fixture(t);
  const before = check();
  change(db => db.exec("INSERT INTO investigation_notes VALUES('later','c','test','P26 rollback',1)"));
  assert.throws(() => check('Changed'), /Move the synthetic/);
  renameSync(join(evidence,file), join(dir,file));
  assert.equal(check('Changed').logicalSha256, before.logicalSha256);
  const generation = 'ws-' + 'a'.repeat(24);
  mkdirSync(join(evidence,generation));
  writeFileSync(join(evidence,generation,file),bytes);
  change(db => {
    db.exec("DELETE FROM investigation_notes WHERE id='later'; INSERT INTO audit_logs VALUES(2,0,'workspace_restore','database','id','{}');");
    db.prepare('UPDATE evidence SET managed_filename=?').run(generation + '/' + file);
    db.prepare("INSERT INTO evidence_custody VALUES('v',?,1,'test','integrity_verified','')").run(id);
  });
  assert.equal(check('Restored').logicalSha256, before.logicalSha256);
  change(db => db.exec("UPDATE alerts SET status='triage'"));
  assert.notEqual(check('Restarted').logicalSha256, before.logicalSha256);
});

test('observer rejects a missing analysis association, changed frame and stale schema history', t => {
  const { change, check } = fixture(t);
  change(db => db.exec('DELETE FROM ioc_observations WHERE event_id=2'));
  assert.throws(() => check(), /IOC/);
  change(db => db.exec('UPDATE evtx_records SET frame=zeroblob(48) WHERE event_id=3'));
  assert.throws(() => check(), /frame mismatch/);
  change(db => db.exec('DELETE FROM schema_migrations WHERE version=6'));
  assert.throws(() => check(), /Schema history/);
});

test('observer rejects changed evidence, traversal and pending journals', t => {
  const { dir, evidence, change, check } = fixture(t);
  writeFileSync(join(evidence,file),Buffer.alloc(bytes.length));
  assert.throws(() => check(), /SHA-256/);
  change(db => db.prepare('UPDATE evidence SET managed_filename=?').run('../' + file));
  assert.throws(() => check(), /Invalid managed path/);
  writeFileSync(join(dir,'threattrace.db-wal'),'uncommitted');
  assert.throws(() => check(), /Pending journal/);
});
