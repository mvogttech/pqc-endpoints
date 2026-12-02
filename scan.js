import tls from 'node:tls';
import { X509Certificate } from 'node:crypto';
import { isIP } from 'node:net';

export const probeGroup = 'X25519MLKEM768';

function certificates(socket) {
  let cert = socket.getPeerCertificate(true);
  const seen = new Set();
  const chain = [];
  while (cert?.raw && !seen.has(cert.fingerprint256)) {
    seen.add(cert.fingerprint256);
    const x509 = new X509Certificate(cert.raw);
    let publicKey = null;
    try { publicKey = x509.publicKey.asymmetricKeyType ?? null; } catch { /* Provider cannot decode this key. */ }
    chain.push({ fingerprint256: cert.fingerprint256, publicKey,
      signatureAlgorithm: x509.signatureAlgorithm ?? null,
      signatureAlgorithmOid: x509.signatureAlgorithmOid ?? null });
    cert = cert.issuerCertificate;
  }
  return chain;
}

function handshake(target, timeout, group, peer) {
  const servername = isIP(target.host) ? undefined : target.host.replace(/\.$/, '');
  const offer = group || tls.DEFAULT_ECDH_CURVE;
  const destination = peer || target.resolveAddress || target.host;
  const base = { offer, sni: servername ?? null };
  let stage = isIP(destination) ? 'tcp' : 'dns';
  return new Promise(resolve => {
    let socket;
    let connectedPeer = null;
    const timer = setTimeout(() => finish({ status: 'error', reason: 'TIMEOUT' }), timeout);
    function finish(result) {
      clearTimeout(timer);
      socket?.destroy();
      if (result.reason === 'ERR_SSL_NO_SUITABLE_GROUPS') stage = 'client';
      resolve({ ...base, peer: connectedPeer, ...(result.status === 'error' && { stage }), ...result });
    }
    try {
      socket = tls.connect({ host: destination, port: target.port, servername,
        rejectUnauthorized: false, ...(group && { minVersion: 'TLSv1.3', ecdhCurve: group }) });
      socket.on('lookup', err => { if (!err) stage = 'tcp'; });
      socket.once('connect', () => {
        connectedPeer = socket.remoteAddress;
        stage = 'tls';
      });
      socket.once('error', err => finish({
        status: 'error', reason: err.code || err.message
      }));
      socket.once('close', () => finish({ status: 'error', reason: 'CONNECTION_CLOSED' }));
      socket.once('secureConnect', () => {
        try {
          stage = 'evidence';
          const key = socket.getEphemeralKeyInfo();
          const protocol = socket.getProtocol();
          const cipher = socket.getCipher().standardName;
          // TLS 1.2 suite names identify the exchange even when no named group is exposed.
          const legacyExchange = protocol === 'TLSv1.2'
            ? /^TLS_(RSA|(?:EC)?DHE?)(?:_(?:RSA|DSS|ECDSA|anon))?_WITH_/.exec(cipher)?.[1]
            : null;
          finish({ status: 'connected', protocol,
            cipher, group: key?.name || null, ephemeralKeyType: key?.type || null,
            keyExchange: key?.name || legacyExchange || null,
            handshakeSignature: null, chain: certificates(socket),
            trusted: socket.authorized, trustError: socket.authorizationError || null });
        } catch (err) { finish({ status: 'error', reason: err.code || err.message }); }
      });
    } catch (err) { finish({ status: 'error', reason: err.code || err.message }); }
  });
}

export async function scan(target, timeout, requestedGroup) {
  const group = requestedGroup || probeGroup;
  const observedAt = new Date().toISOString();
  const baseline = await handshake(target, timeout);
  let probe;
  if (!requestedGroup && baseline.group?.toLowerCase() === group.toLowerCase()) {
    probe = { status: 'observed-by-default', group: baseline.group };
  } else {
    try {
      tls.createSecureContext({ minVersion: 'TLSv1.3', ecdhCurve: group });
      probe = await handshake(target, timeout, group, baseline.peer);
      if (probe.status === 'connected') {
        // A successful TLS 1.3 handshake with a single allowed group can report its OpenSSL alias.
        probe.status = probe.group ? 'supported-when-requested' : 'inconclusive';
        if (!probe.group) Object.assign(probe, { stage: 'evidence', reason: 'GROUP_UNAVAILABLE' });
      } else if (probe.stage === 'client') {
        probe.status = 'local-group-unavailable';
      } else {
        // A fatal handshake alert rejects this entire offer. Its cause can be unrelated to the group.
        probe.status = /ALERT_(HANDSHAKE_FAILURE|PROTOCOL_VERSION)/.test(probe.reason)
          ? 'offer-rejected' : 'inconclusive';
      }
    } catch (err) { probe = { status: 'local-group-unavailable', stage: 'client', offer: group, reason: err.code || err.message }; }
  }
  return { ...target, observedAt, baseline, probe };
}

