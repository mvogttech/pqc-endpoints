#!/usr/bin/env node
import { parseArgs } from 'node:util';
import { applyOverrides, inputs } from './inputs.js';
import { csvReport, plainReport, remediationReport } from './report.js';
import { scan } from './scan.js';
import { selectProvider } from './provider.js';
import { cnsaVerdict, findings, policySource, providerHints, remediation, revision } from './policy.js';

const usage = `Usage: pqc-endpoints scan [host[:port] ...] [--file endpoints.txt|endpoints.csv]
  --profile inventory|cnsa-2.0   --format plain|table|json|csv (default plain)
  --group name                   request a single TLS 1.3 group on a separate connection
  --provider name                override automatic provider hints for all targets
                                 generic, ${providerHints.join(', ')}
  --resolve host:port:address    override the destination IP; repeat for distinct endpoints
  --concurrency 1..32            --timeout 1..120000 (milliseconds per handshake)
  --fail-on rule=status          repeat to enforce individual findings
  --fail-incomplete              exit 3 for an incomplete measurement
`;
function integer(value, fallback, max) {
  if (value === undefined) return fallback;
  if (!/^\d+$/.test(value) || Number(value) < 1 || Number(value) > max) throw Error('expected integer from 1 to ' + max);
  return Number(value);
}

async function main() {
  const { values, positionals } = parseArgs({ allowPositionals: true, options: {
    help: { type: 'boolean', short: 'h' }, file: { type: 'string', multiple: true, default: [] }, timeout: { type: 'string' },
    concurrency: { type: 'string' }, profile: { type: 'string', default: 'inventory' },
    format: { type: 'string', default: 'plain' }, 'fail-on': { type: 'string', multiple: true, default: [] },
    group: { type: 'string' }, provider: { type: 'string' }, resolve: { type: 'string', multiple: true, default: [] },
    'fail-incomplete': { type: 'boolean' }
  } });
  if (values.help) return console.log(usage);
  if (positionals.shift() !== 'scan') throw Error(usage);
  if (values.provider !== undefined && values.provider !== 'generic' && !providerHints.includes(values.provider)) {
    throw Error('--provider accepts generic, ' + providerHints.join(', '));
  }
  if (values.group !== undefined && (!/^[A-Za-z0-9][A-Za-z0-9_-]*$/.test(values.group) || /^(auto|default)$/i.test(values.group))) {
    throw Error('--group expects a single TLS group name, for example MLKEM1024');
  }
  if (!['plain', 'table', 'json', 'csv'].includes(values.format) || !['inventory', 'cnsa-2.0'].includes(values.profile)) {
    throw Error('invalid format or profile');
  }
  const allowed = {
    'key-establishment': ['hybrid','post-quantum','classical','unknown'],
    'cnsa-key-establishment': ['parameter-match','profile-review','mismatch','unknown'],
    'cnsa-encryption': ['parameter-match','mismatch','unknown'],
    'cnsa-leaf-key': ['parameter-match','profile-review','mismatch','unknown'],
    'cnsa-handshake-signature': ['unknown']
  };
  for (const filter of values['fail-on']) {
    const [rule, status, extra] = filter.split('=');
    if (extra !== undefined || !Object.hasOwn(allowed, rule) || !allowed[rule].includes(status) ||
        (rule.startsWith('cnsa-') && values.profile !== 'cnsa-2.0')) throw Error('invalid finding filter: ' + filter);
  }
  const timeout = integer(values.timeout, 5000, 120000);
  const concurrency = integer(values.concurrency, 4, 32);
  if (values.file.length > 1) throw Error('--file may be supplied only once');
  const targets = await inputs(positionals, values.file[0]);
  applyOverrides(targets, values.resolve);
  const results = [];
  const queue = targets.entries();
  async function worker() {
    for (const [i, target] of queue) {
      const result = await scan(target, timeout, values.group);
      const checks = findings(result.baseline, 'cnsa-2.0');
      result.cnsaVerdict = cnsaVerdict(checks);
      Object.assign(result, await selectProvider(result, values.provider, timeout));
      result.remediation = remediation(checks, result.providerHint, result.providerSource);
      result.findings = values.profile === 'cnsa-2.0' ? checks : checks.slice(0, 1);
      results[i] = result;
    }
  }
  await Promise.all(Array.from({ length: Math.min(targets.length, concurrency) }, worker));
  if (values.format === 'json') {
    console.log(JSON.stringify({ schemaVersion: 1, node: process.version, openssl: process.versions.openssl,
      profile: values.profile, revision, policySource, results }, null, 2));
  } else if (values.format === 'plain') {
    console.log(results.map(plainReport).join('\n\n'));
  } else if (values.format === 'csv') {
    process.stdout.write(csvReport(results, values.profile) + '\r\n');
  } else {
    console.table(results.map(r => ({
      endpoint: (r.host.includes(':') ? '[' + r.host + ']' : r.host) + ':' + r.port,
      'CNSA 2.0 (connection)': r.cnsaVerdict.status,
      provider: r.providerHint ? r.providerHint + ' (' + r.providerSource + ')' : 'unknown',
      exchange: r.findings[0].observed || r.baseline.reason || 'unknown', probe: r.probe.status,
      key: r.baseline.chain?.[0]?.publicKey || 'unknown',
      trust: r.baseline.trusted ? 'verified' : r.baseline.trustError || 'unknown',
      findings: r.findings.map(f => f.rule + '=' + f.status).join(' ')
    })));
    for (const r of results.filter(r => r.remediation.length)) console.log('\n' + remediationReport(r, true));
  }
  const incomplete = results.some(r => r.findings.some(f => f.status === 'unknown') ||
    ['inconclusive','local-group-unavailable'].includes(r.probe.status));
  if (values['fail-incomplete'] && incomplete) process.exitCode = 3;
  else if (results.some(r => r.findings.some(f => values['fail-on'].includes(f.rule + '=' + f.status)))) process.exitCode = 2;
}
main().catch(err => { console.error(err.message); process.exitCode = 1; });

