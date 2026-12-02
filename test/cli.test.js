import test from 'node:test';
import assert from 'node:assert/strict';
import tls from 'node:tls';
import net from 'node:net';
import { mkdtemp, rm, readFile, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import { applyOverrides, endpoint } from '../inputs.js';
import { plainReport } from '../report.js';
import { parse } from 'csv-parse/sync';
import { cnsaVerdict, findings, providerHints, remediation } from '../policy.js';

const run = promisify(execFile);
const cli = process.env.PQC_TEST_CLI || fileURLToPath(new URL('../cli.js', import.meta.url));
async function invoke(args) {
  try { const { stdout } = await run(process.execPath, [cli, 'scan', ...args]); return { code: 0, stdout }; }
  catch (err) { return err; }
}
function listen(server) {
  return new Promise(resolve => server.listen(0, '127.0.0.1', () => resolve('127.0.0.1:' + server.address().port)));
}

test('normalize equivalent endpoints and reject malformed targets', () => {
  assert.deepEqual(endpoint('https://EXAMPLE.com:443/foo'), endpoint('example.com'));
  assert.deepEqual(endpoint('[::1]:8443'), { host: '::1', port: 8443 });
  assert.throws(() => endpoint('http://example.com'));
  assert.throws(() => endpoint('https://user@host'));
  for (const raw of ['010.0.0.1', '192.168.1', 'https://0x7f000001/path', '2130706433',
    'https:///docs', 'https:////reports', 'https://@example.com', 'example.com:']) {
    assert.throws(() => endpoint(raw), undefined, raw);
  }
  assert.deepEqual(endpoint('::1'), endpoint('https://[::1]/doc'));
  assert.deepEqual(endpoint('https://192.0.2.9:8443/path'), { host: '192.0.2.9', port: 8443 });
});

test('empty file flags fail even with a positional target', async () => {
  for (const flag of [['--file='], ['--file', '']]) {
    const reply = await invoke(['127.0.0.1:1', ...flag]);
    assert.equal(reply.code, 1);
    assert.match(reply.stderr, /--file.*path/);
    assert.equal(reply.stdout, '');
  }
});

test('resolve accepts bare IPv4 and bracketed IPv6 only', () => {
  const entry = 'origin.test:443:';
  for (const address of ['[127.0.0.1', '127.0.0.1]', '[127.0.0.1]', '::1', '[::1', '::1]', '[[::1]]']) {
    assert.throws(() => applyOverrides([endpoint('origin.test')], [entry + address]), /--resolve/, address);
  }
  for (const [address, expected] of [['127.0.0.1', '127.0.0.1'], ['[::1]', '::1']]) {
    const target = endpoint('origin.test');
    applyOverrides([target], [entry + address]);
    assert.equal(target.resolveAddress, expected);
  }
});

test('plain probe output identifies an independently reached peer', () => {
  const probe = { status: 'supported-when-requested', offer: 'MLKEM1024', group: 'MLKEM1024', peer: '192.0.2.2' };
  for (const peer of [undefined, '192.0.2.1', probe.peer]) {
    const text = plainReport({ host: 'api.example', port: 443, baseline: { status: 'error', peer },
      probe, cnsaVerdict: { status: 'inconclusive' }, remediation: [] });
    const line = text.split('\n').find(s => s.startsWith('Separate probe'));
    assert.equal(line.includes('peer 192.0.2.2'), peer !== probe.peer);
  }
});

test('missing and unfamiliar evidence stays unknown', () => {
  for (const baseline of [{}, { group: 'futureGroup' }]) {
    assert.equal(findings(baseline, 'cnsa-2.0')[1].status, 'unknown');
  }
});

test('remediation follows confirmed mismatches and the supplied edge owner', () => {
  const baseline = { group: 'X25519', cipher: 'TLS_AES_128_GCM_SHA256', chain: [{ publicKey: 'rsa' }] };
  const checks = findings(baseline, 'cnsa-2.0');
  const generic = remediation(checks);
  assert.deepEqual(generic.map(r => r.rule), ['cnsa-key-establishment', 'cnsa-encryption', 'cnsa-leaf-key']);
  assert.match(generic[1].action, /AES-256/);
  assert.ok(remediation(checks, 'cloudflare').every(r => r.action.includes('Cloudflare')));
  for (const provider of providerHints) {
    const advice = remediation(checks, provider);
    assert.deepEqual(advice.map(r => r.rule), generic.map(r => r.rule));
    assert.ok(advice.every(r => typeof r.action === 'string' && r.action.length > 0), provider);
    assert.deepEqual(remediation(findings({}, 'cnsa-2.0'), provider), []);
  }
  assert.deepEqual(remediation(findings({}, 'cnsa-2.0')), []);
  assert.deepEqual(remediation(findings({ group: 'SecP384r1MLKEM1024', cipher: 'TLS_AES_256_GCM_SHA384',
    chain: [{ publicKey: 'ml-dsa-87' }] }, 'cnsa-2.0')), []);
});

test('matching parameters and review-only hybrids cannot establish compliance', () => {
  for (const group of ['MLKEM1024', 'SecP384r1MLKEM1024']) {
    const baseline = { group, cipher: 'TLS_AES_256_GCM_SHA384', chain: [{ publicKey: 'ml-dsa-87' }] };
    const verdict = cnsaVerdict(findings(baseline, 'cnsa-2.0'));
    assert.equal(verdict.status, 'inconclusive');
    assert.match(verdict.explanation, /unverified/);
  }
});

test('CLI verifies real handshakes, inputs and policy exits', async t => {
  const dir = await mkdtemp(join(tmpdir(), 'pqc-test-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const keyFile = join(dir, 'key.pem'), certFile = join(dir, 'cert.pem');
  await run('openssl', ['req','-x509','-newkey','rsa:2048','-nodes','-keyout',keyFile,
    '-out',certFile,'-days','1','-subj','/CN=localhost','-addext','subjectAltName=DNS:origin.test']);
  const key = await readFile(keyFile), cert = await readFile(certFile);
  for (const [cipher, exchange] of [['DHE-RSA-AES256-GCM-SHA384', 'DHE'], ['AES256-GCM-SHA384', 'RSA']]) {
    const legacy = tls.createServer({ key, cert, minVersion: 'TLSv1.2', maxVersion: 'TLSv1.2',
      dhparam: 'auto', ciphers: cipher }, s => s.end());
    const addr = await listen(legacy);
    t.after(() => new Promise(r => legacy.close(r)));
    const reply = await invoke([addr, '--format', 'json', '--profile', 'cnsa-2.0', '--fail-on', 'key-establishment=classical']);
    assert.equal(reply.code, 2, reply.stderr);
    const [record] = JSON.parse(reply.stdout).results;
    assert.equal(record.baseline.keyExchange, exchange);
    assert.equal(record.findings[0].status, 'classical');
    assert.equal(record.findings[1].status, 'mismatch');
  }
  const groups = ['X25519'];
  try { tls.createSecureContext({ ecdhCurve: 'X25519MLKEM768' }); groups.push('X25519MLKEM768'); }
  catch { t.diagnostic('Local provider lacks X25519MLKEM768'); }
  const targets = [];
  for (const group of groups) {
    const server = tls.createServer({ key, cert, minVersion: 'TLSv1.3', ecdhCurve: group }, s => s.end());
    targets.push(await listen(server));
    t.after(() => new Promise(r => server.close(r)));
  }
  const txt = join(dir, 'targets.txt'), csv = join(dir, 'targets.csv');
  await writeFile(txt, '# local fixtures\r\n' + targets.join('\r\n'));
  await t.test('rejects repeated inventory files before reading either one', async () => {
    const reply = await invoke(['--file', join(dir, 'missing.txt'), '--file=' + txt]);
    assert.equal(reply.code, 1);
    assert.match(reply.stderr, /--file.*only once/);
  });
  await writeFile(csv, 'endpoint,owner,data_sensitivity\r\n' + targets.map(x => x + ',"SRE, TLS",high').join('\r\n'));
  for (const args of [targets, ['--file', txt], ['--file', csv]]) {
    const reply = await invoke([...args,'--profile','cnsa-2.0','--format','json','--fail-on','cnsa-key-establishment=mismatch']);
    assert.equal(reply.code, 2, reply.stderr);
    const { results } = JSON.parse(reply.stdout);
    assert.equal(results.length, groups.length);
    for (const [i,r] of results.entries()) {
      assert.equal(r.baseline.group, groups[i]);
      assert.equal(r.baseline.protocol, 'TLSv1.3');
      assert.equal(r.baseline.chain[0].publicKey, 'rsa');
      assert.equal(r.baseline.trusted, false);
      assert.equal(r.baseline.handshakeSignature, null);
      assert.equal(r.findings[0].status, i ? 'hybrid' : 'classical');
      assert.equal(r.findings[1].status, 'mismatch');
      assert.equal(r.cnsaVerdict.status, 'noncompliant');
      assert.match(r.cnsaVerdict.explanation, /ML-KEM-1024/);
      assert.equal(r.probe.status, i ? 'observed-by-default' : groups.length === 2 ? 'offer-rejected' : 'local-group-unavailable');
      if (args.includes(csv)) assert.equal(r.inventory[0].owner, 'SRE, TLS');
    }
  }
  if (groups.length === 2) {
    const setup = join(dir, 'classic.cjs');
    await writeFile(setup, "require('node:tls').DEFAULT_ECDH_CURVE = 'X25519';");
    const classicalClient = await run(process.execPath, ['--require', setup, cli, 'scan', targets[1], '--format','json']);
    const [result] = JSON.parse(classicalClient.stdout).results;
    assert.equal(result.baseline.status, 'error');
    assert.equal(result.probe.status, 'supported-when-requested');
  }
  const silent = net.createServer(s => s.resume());
  const stalled = await listen(silent);
  t.after(() => new Promise(r => silent.close(r)));
  const partial = await invoke([targets[0], stalled, '--timeout','500','--fail-incomplete','--format','json']);
  assert.equal(partial.code, 3, partial.stderr);
  const { results } = JSON.parse(partial.stdout);
  assert.equal(results[0].baseline.status, 'connected');
  assert.equal(results[1].baseline.reason, 'TIMEOUT');
  assert.equal(results[1].cnsaVerdict.status, 'inconclusive');
  assert.equal(results[1].baseline.stage, 'tls');
  await t.test('retains the connected peer on TLS timeout and early disconnect', async () => {
    assert.equal(results[1].baseline.peer, '127.0.0.1');
    const closing = net.createServer(socket => socket.once('data', () => socket.destroy()));
    const target = await listen(closing);
    try {
      const reply = await invoke([target, '--group', 'X25519', '--format', 'json']);
      const [record] = JSON.parse(reply.stdout).results;
      for (const session of [record.baseline, record.probe]) {
        assert.equal(session.stage, 'tls');
        assert.equal(session.peer, '127.0.0.1');
      }
    } finally { await new Promise(resolve => closing.close(resolve)); }
  });
  const port = targets[0].split(':')[1];
  const origin = 'origin.test:' + port;
  const override = ['--resolve', origin + ':127.0.0.1'];
  const trustedEnv = { env: { ...process.env, NODE_EXTRA_CA_CERTS: certFile } };
  await t.test('sends dotless SNI on both handshakes for an absolute DNS name', async () => {
    const names = [];
    const server = tls.createServer({ key, cert, SNICallback(name, cb) {
      names.push(name);
      cb(null, tls.createSecureContext({ key, cert }));
    } }, socket => socket.end());
    const addr = await listen(server);
    try {
      const target = 'origin.test.:' + addr.split(':')[1];
      const reply = await invoke([target, '--resolve', target + ':127.0.0.1', '--group', 'X25519', '--format', 'json']);
      const [record] = JSON.parse(reply.stdout).results;
      assert.equal(record.host, 'origin.test.');
      assert.deepEqual(names, ['origin.test', 'origin.test']);
    } finally { await new Promise(resolve => server.close(resolve)); }
  });
  // Route the TLS connection to the trusted fixture and provide deterministic attribution DNS.
  const dnsFixture = join(dir, 'edge-dns.cjs');
  await writeFile(dnsFixture, `
    const dns = require('node:dns');
    const lookup = dns.lookup;
    dns.lookup = (name, options, cb) => lookup(name === 'origin.test' ? '127.0.0.1' : name, options, cb);
    dns.promises.Resolver.prototype.resolveCname = async () => ['fixture.cloudfront.net'];
    dns.promises.Resolver.prototype.resolve4 = async () => ['127.0.0.1'];
  `);
  const detected = await run(process.execPath, ['--require', dnsFixture, cli, 'scan', origin, '--format', 'json'], trustedEnv);
  const [edge] = JSON.parse(detected.stdout).results;
  assert.equal(edge.baseline.trusted, true);
  assert.equal(edge.providerHint, 'aws-cloudfront');
  assert.equal(edge.providerSource, 'dns');
  assert.equal(edge.providerEvidence, 'fixture.cloudfront.net');
  assert.match(edge.remediation[0].action, /CloudFront viewer TLS/);
  const trusted = await run(process.execPath, [cli, 'scan', origin, ...override, '--group','X25519','--format','json'], trustedEnv);
  const [pinned] = JSON.parse(trusted.stdout).results;
  for (const session of [pinned.baseline, pinned.probe]) {
    assert.equal(session.sni, 'origin.test');
    assert.equal(session.peer, '127.0.0.1');
    assert.equal(session.trusted, true);
    assert.equal(session.group, 'X25519');
  }
  assert.equal(pinned.probe.status, 'supported-when-requested');
  const wrong = 'wrong.test:' + port;
  const mismatch = await run(process.execPath, [cli,'scan',wrong,'--resolve',wrong + ':127.0.0.1'], trustedEnv);
  assert.match(mismatch.stdout, /ERR_TLS_CERT_ALTNAME_INVALID/);
  assert.match(mismatch.stdout, /Key exchange +X25519 \(classical\) +ML-KEM-1024 +MISMATCH/);
  assert.match(mismatch.stdout, /Handshake signature +Unavailable +ML-DSA-87 +UNKNOWN/);
  assert.match(mismatch.stdout, /Remediation\s+Key exchange:/);
  const args = [targets[0], '--format', 'json', '--profile', 'cnsa-2.0', '--fail-on', 'cnsa-key-establishment=mismatch'];
  const control = await invoke(args);
  assert.equal(control.code, 2);
  const [generic] = JSON.parse(control.stdout).results;
  await t.test('a group the client cannot offer leaves the default verdict intact', async () => {
    const reply = await invoke([...args, '--group', 'secp256k1', '--fail-incomplete']);
    assert.equal(reply.code, 3);
    const [record] = JSON.parse(reply.stdout).results;
    assert.equal(record.probe.status, 'local-group-unavailable');
    assert.equal(record.probe.stage, 'client');
    assert.equal(record.probe.reason, 'ERR_SSL_NO_SUITABLE_GROUPS');
    assert.deepEqual(record.cnsaVerdict, generic.cnsaVerdict);
  });
  assert.equal(generic.providerHint, undefined);
  for (const provider of providerHints) {
    const managed = await invoke([...args, '--provider', provider]);
    assert.equal(managed.code, control.code, provider);
    const [result] = JSON.parse(managed.stdout).results;
    assert.equal(result.providerHint, provider);
    assert.deepEqual(result.findings, generic.findings, provider);
    assert.deepEqual(result.cnsaVerdict, generic.cnsaVerdict, provider);
    assert.notDeepEqual(result.remediation, generic.remediation, provider);
  }
  assert.equal((await invoke([...args, '--provider', 'aws'])).code, 1);
  const unsupported = await invoke([targets[0],'--group','AbsentGroup','--format','json']);
  assert.equal(JSON.parse(unsupported.stdout).results[0].probe.stage, 'client');
  assert.equal((await invoke([targets[0],'--group','X25519:P-256'])).code, 1);
  assert.equal((await invoke([targets[0],...override])).code, 1);
  const v6 = [{ host: 'origin.test', port: 443 }];
  applyOverrides(v6, ['origin.test:443:[::1]']);
  assert.equal(v6[0].resolveAddress, '::1');
  await writeFile(csv, ['endpoint,owner,data_sensitivity,confidentiality_period', origin + ',"Team ""A"", West",high,10 years', origin + ',=unsafe,low,1 year'].join('\n'));
  const exported = await invoke(['--file',csv,...override,'--group','X25519','--profile','cnsa-2.0','--format','csv']);
  assert.equal(exported.code, 0, exported.stderr);
  const rows = parse(exported.stdout, { columns: true, skip_empty_lines: true });
  assert.equal(rows.length, 2);
  assert.equal(rows[0].owner, 'Team "A", West');
  assert.equal(rows[1].owner, "'=unsafe");
  assert.equal(rows[0].confidentiality_period, '10 years');
  assert.equal(rows[0].peer, '127.0.0.1');
  assert.equal(rows[0]['cnsa-key-establishment'], 'mismatch');
  assert.equal(rows[0].cnsa_verdict, 'noncompliant');
  assert.match(rows[0].cnsa_remediation, /ML-DSA-87/);
  assert.equal(rows[0].probe_status, 'supported-when-requested');
  assert.match(rows[0].baseline_diagnostic, /Certificate verification failed/);
  let providerSupportsKem = true;
  try { tls.createSecureContext({ ecdhCurve: 'MLKEM1024' }); } catch { providerSupportsKem = false; }
  if (providerSupportsKem) {
    const kem = tls.createServer({ key, cert, minVersion: 'TLSv1.3', ecdhCurve: 'MLKEM1024' }, s => s.end());
    const target = await listen(kem);
    t.after(() => new Promise(r => kem.close(r)));
    const reply = await invoke([target,'--group','MLKEM1024','--format','json']);
    const measurement = JSON.parse(reply.stdout).results[0].probe;
    assert.equal(measurement.status, 'supported-when-requested');
    assert.match(measurement.group, /^MLKEM1024$/i);
  }
  await writeFile(csv, 'endpoint\nhttps://name:99999');
  assert.match((await invoke(['--file', csv])).stderr, /targets\.csv:2/);
  await writeFile(csv, 'endpoint\nhttps:///docs');
  assert.match((await invoke(['--file', csv])).stderr, /targets\.csv:2/);
  await writeFile(txt, '# endpoints\n010.0.0.1');
  assert.match((await invoke(['--file', txt])).stderr, /targets\.txt:2/);
});

