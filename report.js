import { findings } from './policy.js';

const nextCheck = {
  dns: 'Check the hostname and DNS resolver, or supply a known address with --resolve.',
  tcp: 'Check that the address is reachable and the port has a listener.',
  tls: 'Check that this port accepts direct TLS and that the client and listener have compatible settings.',
  client: 'Check the group name and whether the local Node/OpenSSL build supports it.',
  evidence: 'This runtime could not read the negotiated evidence.'
};

function diagnostic(session) {
  if (session.stage) return `${session.stage.toUpperCase()} (${session.reason}). ${nextCheck[session.stage]}`;
  if (session.trusted === false) return `Certificate verification failed (${session.trustError}). Check the hostname, certificate chain and local trust store.`;
  if (session.status === 'connected' && !session.keyExchange && !session.group) return 'The runtime did not identify the key exchange.';
  return '';
}

function address(r) {
  return (r.host.includes(':') ? '[' + r.host + ']' : r.host) + ':' + r.port;
}

const checkColumns = {
  'cnsa-key-establishment': ['Key exchange', 'ML-KEM-1024'],
  'cnsa-encryption': ['Encryption', 'AES-256'],
  'cnsa-leaf-key': ['Certificate key', 'ML-DSA-87'],
  'cnsa-handshake-signature': ['Handshake signature', 'ML-DSA-87']
};

export function remediationReport(r, includeAddress = false) {
  const lines = [includeAddress ? 'Remediation for ' + address(r) : 'Remediation'];
  for (const { rule, action } of r.remediation) {
    lines.push('  ' + checkColumns[rule][0] + ': ' + action);
  }
  if (r.providerSource === 'peer-ip') {
    lines.push('  The peer IP identifies the network. Confirm where TLS terminates, then rescan the public hostname.');
    return lines.join('\n');
  }
  lines.push(r.providerHint === 'cloudflare'
    ? '  If Cloudflare cannot provide the required profile, evaluate a different public TLS termination service.'
    : '  If a CDN or load balancer terminates public TLS, apply these changes there.',
    '  Origin settings affect a separate connection. Rescan the public hostname after rollout.');
  return lines.join('\n');
}

export function plainReport(r) {
  const { baseline: b, probe: p } = r;
  const peer = b.peer || r.resolveAddress;
  const lines = [address(r) + (peer ? ' (' + peer + ')' : ''),
    'NSA/CSS CNSA 2.0   ' + r.cnsaVerdict.status.toUpperCase() + '   (default connection)'];
  if (r.providerHint) {
    const basis = r.providerEvidence ? r.providerSource + ': ' + r.providerEvidence : r.providerSource;
    lines.push(`Provider hint      ${r.providerHint} (${basis})`);
  }

  if (b.status === 'connected') {
    lines.push(`Connection         ${b.protocol}  |  Certificate trust: ${b.trusted ? 'verified' : 'unverified'}`, '');
    const checks = r.findings.length > 1 ? r.findings : findings(b, 'cnsa-2.0');
    const rows = [['Check', 'Observed', 'Expected', 'Result']];
    for (const f of checks.slice(1)) {
      const [label, expected] = checkColumns[f.rule];
      let observed = f.observed || 'Unavailable';
      if (f.rule === 'cnsa-key-establishment' && f.observed && checks[0].status !== 'unknown') {
        observed += ' (' + checks[0].status + ')';
      }
      if (f.rule === 'cnsa-leaf-key' && f.observed) observed = observed.toUpperCase();
      const status = { 'parameter-match': 'MATCH', 'profile-review': 'REVIEW' }[f.status] || f.status.toUpperCase();
      rows.push([label, observed, expected, status]);
    }
    const widths = rows[0].map((_, i) => Math.max(...rows.map(row => row[i].length)));
    for (const row of rows) {
      lines.push(row.map((cell, i) => i === row.length - 1 ? cell : cell.padEnd(widths[i])).join('  '));
    }
  } else {
    lines.push('Default handshake  Failed');
  }
  const baselineIssue = diagnostic(b);
  if (baselineIssue) lines.push(baselineIssue);
  if (p.status !== 'observed-by-default') {
    const state = { 'supported-when-requested': 'negotiated ' + p.group,
      'offer-rejected': 'TLS offer rejected', 'local-group-unavailable': 'unavailable on this client',
      inconclusive: 'inconclusive' }[p.status];
    const peerInfo = p.peer && p.peer !== b.peer ? '  |  peer ' + p.peer : '';
    lines.push('', `Separate probe     ${p.offer}  |  ${state}${peerInfo}`);
    const probeIssue = diagnostic(p);
    if (probeIssue && probeIssue !== baselineIssue) lines.push(probeIssue);
  }
  if (r.remediation.length) lines.push('', remediationReport(r));
  return lines.join('\n');
}

function csvField(value) {
  let s = String(value ?? '');
  // Inventory text may be opened in a spreadsheet. Neutralize formula prefixes.
  if (/^\s*[=+@-]|^[\t\r\n]/.test(s)) s = "'" + s;
  return '"' + s.replaceAll('"', '""') + '"';
}

export function csvReport(results, profile) {
  const headers = ['endpoint','source','owner','data_sensitivity','confidentiality_period','observed_at','profile',
    'resolve_address','peer','protocol','cipher','group','leaf_key','trusted','baseline_status','baseline_diagnostic',
    'probe_offer','probe_status','probe_peer','probe_group','probe_trusted','probe_diagnostic', ...results[0].findings.map(f => f.rule),
    'cnsa_verdict','cnsa_explanation','cnsa_remediation','provider','provider_source','provider_evidence','key_exchange'];
  const rows = [headers.join(',')];
  for (const r of results) {
    const { baseline: b, probe: p } = r;
    for (const row of r.inventory) {
      rows.push([address(r),row.source,row.owner,row.data_sensitivity,row.confidentiality_period,r.observedAt,profile,
        r.resolveAddress,b.peer,b.protocol,b.cipher,b.group,b.chain?.[0]?.publicKey,b.trusted,b.status,diagnostic(b),
        p.offer || p.group,p.status,p.peer,p.group,p.trusted,diagnostic(p),...r.findings.map(f => f.status),
        r.cnsaVerdict.status,r.cnsaVerdict.explanation,r.remediation.length ? remediationReport(r) : '',
        r.providerHint,r.providerSource,r.providerEvidence,r.findings[0].observed].map(csvField).join(','));
    }
  }
  return rows.join('\r\n');
}

