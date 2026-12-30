// The command line: what it prints, and that names from a log can't send codes to the terminal.
const test = require('node:test'), assert = require('node:assert'), path = require('node:path'), fs = require('node:fs'), os = require('node:os');
const { spawnSync } = require('node:child_process');
const { data } = require('./help.js');
const root = path.join(__dirname, '..'), run = (...a) => spawnSync(process.execPath, [path.join(root, 'tools/straylogon.mjs'), ...a], { encoding: 'utf8' });

test('prints the demo\'s break-in as one story', () => {
  const r = run(path.join(root, 'demo/demo.csv.gz'));
  assert.equal(r.status, 0, r.stderr); assert.match(r.stdout, /5 leads at 40 or more/); assert.match(r.stdout, /100 {2}A story of 5 leads, from 10\.20\.41\.77, WS-147/);
  assert.match(r.stdout, /100 {2}jbrandt asked for tickets to 15 service accounts/);
});
test('reads an event log, and says when nothing stands out', () => {
  assert.match(run(data('asrep-roast.evtx')).stdout, /55 {2}Admin-test signed in|55 {2}admin-test signed in/i);
  assert.match(run(data('one-rc4-ticket.evtx')).stdout, /Nothing scores 40 or more/);
});
test('says what is wrong, and doesn\'t exit with 0', () => {
  for (const [a, like, code] of [[['nope.evtx'], /can't find nope\.evtx/, 1], [[], /Usage/, 2], [['-s', 'loud', 'x'], /--min-score/, 1], [['-n', '0', 'x'], /--top/, 1], [[path.join(root, 'package.json')], /no sign-in events/, 1]]) { const r = run(...a); assert.equal(r.status, code); assert.match(r.stderr, like); }
  assert.equal(run('-v').stdout, 'straylogon ' + require('../package.json').version + '\n');
});
test('names in a log can\'t write to the terminal', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sl-')), f = path.join(dir, 'a.csv');
  try {
    const rows = ['TimeCreated,EventID,Computer,TargetUserName,TargetDomainName,IpAddress,Status,PreAuthType,ServiceName,TicketEncryptionType'];
    for (let i = 0; i < 20; i++) rows.push('2026-11-02T08:00:' + String(i).padStart(2, '0') + 'Z,4771,dc01,ev\x1b[31mil' + i + ',CORP,10.0.0.9,0x18,2,krbtgt/CORP,');
    fs.writeFileSync(f, rows.join('\n'));
    const r = run('-s', '10', f); assert.doesNotMatch(r.stdout + r.stderr, /[\x00-\x09\x0b-\x1f]/); assert.match(r.stdout, /tried passwords on 20 accounts/i);
  } finally { fs.rmSync(dir, { recursive: true }); }
});
