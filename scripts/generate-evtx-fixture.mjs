// Synthetic test data only. Writes MS-EVEN6 BinXML with a shared template,
// typed substitutions, inline UTF-16 names and EVTX frame and chunk checksums.
// No event log is read. Run with Node 22.12+ from the repository root.
import { writeFileSync } from 'node:fs';
import { crc32 } from 'node:zlib';

const head = Buffer.alloc(4096);
const c = Buffer.alloc(65536);
const names = new Map();
let pos = 512;
const byte = n => { pos = c.writeUInt8(n, pos); };
const word = n => { pos = c.writeUInt16LE(n, pos); };
const dword = n => { pos = c.writeUInt32LE(n, pos); };
const qword = n => { pos = c.writeBigUInt64LE(n, pos); };
const put = buf => { pos += buf.copy(c, pos); };
function sized(write) {
  const start = pos;
  dword(0);
  write();
  c.writeUInt32LE(pos - start - 4, start);
}
function name(text) {
  if (names.has(text)) return dword(names.get(text));
  dword(pos + 4);
  names.set(text, pos);
  let hash = 0;
  for (const ch of text) hash = (hash * 65599 + ch.charCodeAt(0)) & 65535;
  const bucket = 128 + 4 * (hash % 64);
  const link = c.readUInt32LE(bucket);
  c.writeUInt32LE(pos, bucket);
  dword(link); word(hash); word(text.length);
  put(Buffer.from(text + '\0', 'utf16le'));
}
const types = [8, 10, 4, 17, 1]; // UInt32, UInt64, UInt8, FILETIME, String
function value(v) {
  if (typeof v === 'number') {
    byte(13); word(v); byte(types[v]);
  } else {
    byte(5); byte(1); word(v.length); put(Buffer.from(v, 'utf16le'));
  }
}
function element(tag, content, attrs = {}) {
  const keys = Object.keys(attrs);
  byte(keys.length ? 65 : 1); word(65535);
  sized(() => {
    name(tag);
    if (keys.length) sized(() => keys.forEach((key, i) => {
      byte(i + 1 === keys.length ? 6 : 70);
      name(key); value(attrs[key]);
    }));
    if (content === null) return byte(3);
    byte(2);
    if (typeof content === 'function') content();
    else value(content);
    byte(4);
  });
}
const guid = '{00000000-0000-4000-8000-000000000001}';
function fragment() { byte(15); byte(1); byte(1); byte(0); }
function template() {
  fragment();
  element('Event', () => {
    element('System', () => {
      element('Provider', null, { Name: 'ThreatTrace-Demo', Guid: guid });
      element('EventID', 0); element('Level', 2);
      element('Task', '12'); element('Opcode', '1'); element('Keywords', '0x8000000000000000');
      element('TimeCreated', null, { SystemTime: 3 });
      element('EventRecordID', 1);
      element('Correlation', null, { ActivityID: guid, RelatedActivityID: guid.replace('1}', '2}') });
      element('Execution', null, { ProcessID: '314', ThreadID: '42' });
      element('Channel', 'Demo/Operational'); element('Computer', 'demo.example.test');
      element('Security', null, { UserID: 'S-1-5-18' });
    });
    element('EventData', () => {
      element('Data', 4, { Name: 'Message' });
      element('Data', '192.0.2.44', { Name: 'SourceIp' });
      element('Data', 'ภาษาไทย & 東京', { Name: 'Label' });
    });
    element('UserData', () => element('DemoPayload', () => element('Note', 'synthetic')));
  }, { xmlns: 'http://schemas.microsoft.com/win/2004/08/events/event' });
  byte(0);
}
let definition;
const levels = [2, 1, 3, 0, 4, 5, 17];
const first = 9007199254740993n;
const ticks = 116444736000000000n + BigInt(Date.UTC(2026, 0, 1)) * 10000n + 1234567n;
let last;
for (const [i, level] of levels.entries()) {
  last = pos;
  const id = first + BigInt(i);
  dword(0x2a2a); dword(0); qword(id); qword(ticks + 10000n + BigInt(i));
  fragment(); byte(12); byte(1); dword(1);
  if (!definition) {
    definition = pos + 4;
    dword(definition); dword(0);
    put(Buffer.from('01000000000000408000000000000000', 'hex'));
    sized(template);
  } else dword(definition);
  const message = Buffer.from((i < 2 ? 'Synthetic -EncodedCommand indicator' : 'Synthetic audit') + '\0', 'utf16le');
  dword(types.length);
  [4, 8, 1, 8, message.length].forEach((length, j) => { word(length); byte(types[j]); byte(0); });
  dword(4104); qword(id); byte(level); qword(ticks + BigInt(i)); put(message);
  byte(0);
  while ((pos + 4) % 8) byte(0);
  const size = pos + 4 - last;
  dword(size); c.writeUInt32LE(size, last + 4);
}
const count = BigInt(levels.length);
c.write('ElfChnk\0');
c.writeBigUInt64LE(1n, 8); c.writeBigUInt64LE(count, 16);
c.writeBigUInt64LE(first, 24); c.writeBigUInt64LE(first + count - 1n, 32);
c.writeUInt32LE(128, 40); c.writeUInt32LE(last, 44); c.writeUInt32LE(pos, 48);
c.writeUInt32LE(crc32(c.subarray(512, pos)), 52);
let hash = 0;
for (let i = 0; i < 16; i += 2) hash = (hash * 65599 + c.readUInt16LE(definition + 4 + i)) & 65535;
c.writeUInt32LE(definition, 384 + (hash % 32) * 4);
c.writeUInt32LE(crc32(c.subarray(128, 512), crc32(c.subarray(0, 120))), 124);
head.write('ElfFile\0'); head.writeBigUInt64LE(first + count, 24);
head.writeUInt32LE(128, 32); head.writeUInt16LE(1, 36); head.writeUInt16LE(3, 38);
head.writeUInt16LE(head.length, 40); head.writeUInt16LE(1, 42);
head.writeUInt32LE(crc32(head.subarray(0, 120)), 124);
writeFileSync('test-data/sample-events.evtx', Buffer.concat([head, c]));
