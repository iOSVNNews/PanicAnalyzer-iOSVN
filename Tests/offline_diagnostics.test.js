// Run with node Tests/offline_diagnostics.test.js. Exercise only the local parser,
// its dictionaries and public sample fixtures; no UI, native host or network.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const read = name => fs.readFileSync(path.join(__dirname, '..', name), 'utf8');
const json = name => JSON.parse(read('assets/' + name + '.json'));
const between = (source, first, last) => {
  const begin = source.indexOf(first);
  const end = source.indexOf(last, begin + 1);
  assert(begin >= 0 && end > begin, first);
  return source.slice(begin, end);
};
const app = read('web/app.js'), lang = read('web/i18n.js');
const ruleDatabases = {
  panic_rules: json('panic_rules'), sensor_database: json('sensor_database'), i2c_rules: json('i2c_rules')
};
const ctx = vm.createContext({ ruleDatabases, LANG: 'vi' });
vm.runInContext(between(lang, 'const I18N =', 'const LANG_ORDER =') +
  between(lang, 'function t(', 'function applyStaticI18n(') +
  between(app, 'function parseTimestamp(', 'function parseAndIngestLogs('), ctx);
const parse = (report, name = 'report.ips') =>
  ctx.parseLogContent(typeof report === 'string' ? report : JSON.stringify(report), name);
const ips = (metadata, body) => JSON.stringify(metadata) + '\n' + JSON.stringify(body, null, 2);
let passed = 0, total = 0;
function test(name, check) {
  ++total;
  try { check(); ++passed; }
  catch (err) { console.error('FAIL:', name, '-', err.message.slice(0, 180)); process.exitCode = 1; }
}

const msg = 'panic(cpu 0 caller 0x10): generic system stop';
test('standard IPS metadata plus report body', () => {
  const r = parse(ips({ bug_type: '210' }, { product: 'iPhone14,3', panicString: msg }));
  assert.equal(r.logType, 'kernel_panic');
  assert.equal(r.product, 'iPhone14,3');
});
test('compact JSON keeps model, quoted message and numeric type', () => {
  const r = parse({ bug_type: 210, product: 'iPhone14,3', panicString: msg + ' "demo"' });
  assert.equal(r.product, 'iPhone14,3');
  assert.equal(r.panicString, msg + ' "demo"');
  assert.equal(r.bugType, '210');
});
test('pretty JSON preserves incident metadata', () => {
  const data = { bug_type: '210', incident_id: 'test-01', os_version: 'iOS', panicString: msg };
  assert.equal(parse(JSON.stringify(data, null, 2)).incidentId, 'test-01');
});
test('blank lines and numeric IPS type do not lose the header', () => {
  const r = parse('\uFEFF\n' + ips({ bug_type: 210 }, { product: 'iPhone14,2', panicString: 'Unclassified report' }));
  assert.equal(r.logType, 'kernel_panic');
  assert.equal(r.product, 'iPhone14,2');
});
test('compact app report keeps the exception and app name', () => {
  const r = parse({ bug_type: 309, procName: 'Example', exception: { type: 'EXC_BAD_ACCESS' } });
  assert.equal(r.appCrash?.name, 'Example');
  assert.equal(r.appCrash.exceptionType, 'EXC_BAD_ACCESS');
});
test('a driver inventory is not the cause of a panic', () => {
  const r = parse(ips({ bug_type: '210' }, { panicString: msg + '\nKernel Extensions in backtrace:\ncom.apple.driver.AppleBCMWLAN' }));
  assert.equal(r.ruleId, 'kernel-panic-unknown');
});
test('unrelated metadata does not become a hardware match', () => {
  const r = parse(ips({ bug_type: '210' }, { panicString: msg, notes: 'AppleBCMWLAN' }));
  assert.equal(r.ruleId, 'kernel-panic-unknown');
});
test('plain-text primary driver evidence is retained', () => {
  assert.equal(parse(msg + ' AppleBCMWLAN', 'example.panic').ruleId, 'wifi-bcmwlan-panic');
});
test('a generic sensor mapping is not evidence about this phone model', () => {
  const r = parse({ bug_type: 210, product: 'iPhone14,3', panicString: msg + '; Missing sensor(s): Prs0' });
  assert.equal(r.missingSensors[0], 'Prs0');
  assert.equal(r.modelSpecific, false);
  assert.notEqual(r.confidence, 'Cao');
});
test('app reports cannot be relabelled by sensor text', () => {
  const r = parse(ips({ bug_type: '309', app_name: 'Example' }, {
    procName: 'Example', exception: { type: 'EXC_CRASH' },
    termination: { namespace: 'SIGNAL', code: 6, reasons: ['Missing sensor(s): Prs0'] }
  }));
  assert.equal(r.logType, 'app_crash');
  assert.equal(r.missingSensors.length, 0);
  assert.match(ctx.computeSignature(r), /^AppCrash::/);
});
test('Jetsam remains a memory event even if a process label resembles a sensor', () => {
  const r = parse(ips({ bug_type: '298' }, { largestProcess: 'Example', note: 'Missing sensor(s): Prs0' }));
  assert.equal(r.ruleId, 'jetsam-memory');
  assert.equal(r.missingSensors.length, 0);
});
test('Jetsam explanations point to the reason, in all locales and without a catalogue hit', () => {
  for (const locale of ['vi', 'en', 'zh']) {
    ctx.LANG = locale;
    for (const body of [{ largestProcess: 'Example' }, { processes: [] }]) {
      const r = parse(ips({ bug_type: '298' }, body));
      assert.match(r.repairAdvice, /reason/);
      assert.doesNotMatch(r.suspectedComponent, /background|Ứng dụng nền|后台/iu);
    }
  }
});
ctx.LANG = 'vi';
test('CPU, wake-ups, memory and I/O are distinct resource reports', () => {
  const signatures = new Set();
  for (const [subtype, id] of [['CPU', 'cpu-resource'], ['WAKEUPS', 'resource-wakeups'], ['MEMORY', 'resource-memory'], ['IO', 'disk-writes']]) {
    assert.equal(parse('EXC_RESOURCE (' + subtype + ')').ruleId, id);
    const app = parse(ips({ bug_type: '309', app_name: 'Example' }, {
      procName: 'Example', exception: { type: 'EXC_RESOURCE', subtype }
    }));
    assert.equal(app.logType, 'app_crash');
    assert.equal(app.ruleId, id);
    assert.match(app.title, /Example/);
    assert(ctx.crashReason(app.appCrash).includes(subtype));
    signatures.add(ctx.computeSignature(app));
  }
  assert.equal(signatures.size, 4);
});
test('timestamps preserve explicit timezone and fractional seconds', () => {
  const when = Date.parse('2026-07-08T03:05:06.125Z');
  for (const text of ['2026-07-08T03:05:06.125Z', '2026-07-08 10:05:06.125 +0700', '2026-07-08T10:05:06.125+07:00'])
    assert.equal(ctx.parseTimestamp(text), when);
});
console.log('Synthetic diagnostic checks: ' + passed + '/' + total);
const samples = json('sample_logs');
const actual = samples.map(sample => parse(sample.content, sample.name).ruleId);
console.log('Bundled fixtures:', actual.join(', '));
assert.deepEqual(actual, [
  'smc-missing-sensor', 'i2c-bus-error', 'storage-ans-nvme', 'watchdog-generic',
  'jetsam-memory', 'dcp-display-panic', 'display-mipi-panic', 'multitouch-panic'
]);
assert.equal(parse('EXC_RESOURCE (unspecified)').ruleId, 'resource-unknown');
assert.equal(parse('diagnostic note without incident data').ruleId, 'unknown-log');
