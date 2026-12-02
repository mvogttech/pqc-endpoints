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
  if (session.status === 'connected' && !session.group) return 'The runtime did not identify a negotiated group.';
  return '';
}

function address(r) {
  return (r.host.includes(':') ? '[' + r.host + ']' : r.host) + ':' + r.port;
}

export function plainReport(r) {
  const { baseline: b, probe: p } = r;
  const lines = [address(r) + (b.peer || r.resolveAddress ? ' (' + (b.peer || r.resolveAddress) + ')' : '')];
  lines.push(`NSA/CSS CNSA 2.0 (observed connection): ${r.cnsaVerdict.status.toUpperCase()}. ${r.cnsaVerdict.explanation}`);
  if (b.status === 'connected') {
    const kind = r.findings[0].status;
    const label = { hybrid: 'Hybrid', classical: 'Classical', 'post-quantum': 'Post-quantum' }[kind];
    lines.push(label ? `${label} key exchange negotiated by default (${b.group}).` :
      `Default key exchange could not be classified (${b.group || 'group unavailable'}).`);
    const key = b.chain?.[0]?.publicKey?.toUpperCase() || 'unknown';
    lines.push(`${b.protocol}, ${b.cipher}. Leaf certificate key: ${key}. Certificate trust: ${b.trusted ? 'verified' : 'unverified'}.`);
  } else lines.push('Default handshake did not complete.');
  if (b.status === 'connected' && r.findings.length === 1) {
    lines.push('The TLS handshake signature is unknown because this runtime does not expose it.');
  }
  if (diagnostic(b)) lines.push(diagnostic(b));
  const name = p.offer || p.group;
  const probeText = {
    'observed-by-default': `${name} was observed on the default connection.`,
    'supported-when-requested': `A separate TLS 1.3 connection requested ${name} and negotiated ${p.group}.`,
    'offer-rejected': `The peer rejected the TLS 1.3 offer restricted to ${name}. The alert applies to the whole offer.`,
    'local-group-unavailable': `This client could not offer ${name}.`,
    inconclusive: `The ${name} probe was inconclusive.`
  };
  lines.push(probeText[p.status]);
  if (diagnostic(p)) lines.push(diagnostic(p));
  const labels = { 'cnsa-key-establishment': 'key exchange', 'cnsa-encryption': 'encryption',
    'cnsa-leaf-key': 'leaf key', 'cnsa-handshake-signature': 'handshake signature' };
  for (const f of r.findings.slice(1)) {
    lines.push(`CNSA ${labels[f.rule]}: ${f.status.replaceAll('-', ' ')}${f.observed ? ' (' + f.observed + ')' : ''}. ${f.reason}`);
  }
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
    'cnsa_verdict','cnsa_explanation'];
  const rows = [headers.join(',')];
  for (const r of results) {
    const { baseline: b, probe: p } = r;
    for (const row of r.inventory) {
      rows.push([address(r),row.source,row.owner,row.data_sensitivity,row.confidentiality_period,r.observedAt,profile,
        r.resolveAddress,b.peer,b.protocol,b.cipher,b.group,b.chain?.[0]?.publicKey,b.trusted,b.status,diagnostic(b),
        p.offer || p.group,p.status,p.peer,p.group,p.trusted,diagnostic(p),...r.findings.map(f => f.status),
        r.cnsaVerdict.status,r.cnsaVerdict.explanation].map(csvField).join(','));
    }
  }
  return rows.join('\r\n');
}

