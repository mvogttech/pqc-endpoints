export const policySource = 'https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF';
export const revision = 'NSA CNSA 2.0 FAQ v2.2 (October 2026), pp. 7, 28';

// These actions apply to the listener measured by the default handshake.
const listenerActions = {
  'cnsa-key-establishment': 'Configure the TLS listener to negotiate ML-KEM-1024 under the applicable profile. Test client support before enforcing it.',
  'cnsa-encryption': 'Configure the TLS cipher policy to negotiate AES-256. For TLS 1.3, test TLS_AES_256_GCM_SHA384.',
  'cnsa-leaf-key': 'Provision an ML-DSA-87 server key and certificate on the TLS listener. Verify client support and chain trust.'
};

const providerActions = {
  'aws-alb': {
    'cnsa-key-establishment': 'On the ALB HTTPS listener, evaluate a CNSA2 interop security policy. Probe with --group MLKEM1024, then rescan with defaults to check for classical fallback.',
    'cnsa-encryption': 'Check the ALB HTTPS listener security policy. The TLS 1.3 CNSA2 INTEROP1 policy uses TLS_AES_256_GCM_SHA384. Test client compatibility before rollout.',
    'cnsa-leaf-key': 'Inspect the ALB listener certificate selected for this hostname. Confirm AWS supports an ML-DSA-87 leaf for this listener before planning a certificate change.'
  },
  'azure-front-door': {
    'cnsa-key-establishment': 'On a Front Door custom domain, a Custom key exchange policy can offer SecP384r1MLKEM1024. Probe that hybrid and review its use under the applicable profile. Default Front Door domains have a fixed Standard policy.',
    'cnsa-encryption': 'Inspect the Front Door domain TLS policy for AES-256 cipher suites. Cipher selection is separate from the key exchange policy.',
    'cnsa-leaf-key': 'Check the Front Door domain certificate configuration. Confirm support for an ML-DSA-87 leaf and a client-trusted chain before replacing the certificate.'
  },
  'aws-cloudfront': {
    'cnsa-key-establishment': 'Check CloudFront viewer TLS capabilities. The documented PQ groups use ML-KEM-768. Ask AWS about ML-KEM-1024 support at the viewer edge.',
    'cnsa-encryption': 'Inspect the CloudFront distribution viewer security policy for TLS_AES_256_GCM_SHA384. Rescan to see which permitted cipher the viewer negotiated.',
    'cnsa-leaf-key': 'Inspect the CloudFront distribution viewer certificate. Confirm CloudFront accepts an ML-DSA-87 leaf before changing the certificate on the distribution.'
  },
  'gcp-load-balancer': {
    'cnsa-key-establishment': 'Check the frontend SSL policy on the Google Cloud target proxy. Its X25519MLKEM768 option uses ML-KEM-768. Confirm ML-KEM-1024 availability for this load balancer.',
    'cnsa-encryption': 'Inspect the Google Cloud frontend SSL policy and TLS version. Confirm whether the permitted TLS 1.3 suites can enforce AES-256 for your clients.',
    'cnsa-leaf-key': 'Inspect the certificate selected by the Google Cloud target proxy. Verify frontend support for an ML-DSA-87 certificate and its chain.'
  },
  akamai: {
    'cnsa-key-establishment': 'Check the Akamai Property Manager PQC Client to Edge behavior and the TLS 1.3 deployment setting. Its documented group is X25519MLKEM768. Ask Akamai about edge ML-KEM-1024 support.',
    'cnsa-encryption': 'Review the Akamai edge TLS cipher profile for this hostname with Akamai. Confirm AES-256 selection with the same client after deployment.',
    'cnsa-leaf-key': 'Check the Akamai edge certificate deployment for this hostname. Confirm ML-DSA-87 support for its enrollment and client trust chain.'
  },
  cloudflare: {
    'cnsa-key-establishment': 'Ask Cloudflare whether your visitor-facing edge supports ML-KEM-1024 under the applicable profile.',
    'cnsa-encryption': 'Ask Cloudflare which visitor-facing cipher policy can negotiate AES-256 for this client.',
    'cnsa-leaf-key': 'Ask Cloudflare whether it can serve an ML-DSA-87 visitor-facing certificate with a chain your clients trust.'
  }
};

export const providerHints = Object.keys(providerActions);

export function remediation(checks, provider, source) {
  const actions = provider && provider !== 'generic' ? providerActions[provider] : listenerActions;
  return checks.filter(f => f.status === 'mismatch').map(f => ({
    rule: f.rule, action: source === 'peer-ip' && provider === 'cloudflare'
      ? `If Cloudflare terminates TLS: ${actions[f.rule]} For TLS passthrough: ${listenerActions[f.rule]}`
      : actions[f.rule]
  }));
}

export function cnsaVerdict(rows) {
  const expected = {
    'cnsa-key-establishment': 'ML-KEM-1024 key establishment',
    'cnsa-encryption': 'AES-256 encryption',
    'cnsa-leaf-key': 'an ML-DSA-87 certificate key'
  };
  const failures = rows.filter(f => f.status === 'mismatch');
  if (failures.length) {
    const differences = failures.map(f => {
      const observed = f.rule === 'cnsa-leaf-key' ? f.observed.toUpperCase() : f.observed;
      return `Observed ${observed}, expected ${expected[f.rule]}.`;
    });
    return { status: 'noncompliant', explanation: differences.join(' ') };
  }
  if (rows.every(f => f.observed == null)) {
    return { status: 'inconclusive', explanation: 'No usable default-handshake evidence was available.' };
  }
  const review = rows.find(f => f.status === 'profile-review');
  return { status: 'inconclusive', explanation: review
    ? `${review.observed} requires profile-specific review. The handshake signature is unverified.`
    : 'No mismatch was established. The handshake signature is unverified, so full compliance cannot be confirmed.' };
}

export function findings(baseline, profile) {
  const { cipher, chain = [] } = baseline;
  const group = baseline.group || baseline.keyExchange;
  const rows = [];
  const add = (rule, observed, status, reason) => rows.push({ rule, observed: observed ?? null, status, reason });
  const hybrid = /^(X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024)$/i.test(group);
  const kem = /^ML-?KEM-?(512|768|1024)$/i.exec(group || '');
  const classical = /^(X25519|X448|prime256v1|secp\d+[rk]1|P-(256|384|521)|ffdhe\d+)$/i.test(group)
    || (baseline.protocol === 'TLSv1.2' && /^(DHE?|ECDHE?|RSA)$/.test(group));
  add('key-establishment', group, hybrid ? 'hybrid' : kem ? 'post-quantum' : classical ? 'classical' : 'unknown',
    'Negotiated key exchange on the default connection');
  if (profile === 'cnsa-2.0') {
    const groupStatus = kem?.[1] === '1024' ? 'parameter-match' :
      /mlkem1024/i.test(group) ? 'profile-review' :
      hybrid || kem || classical ? 'mismatch' : 'unknown';
    add('cnsa-key-establishment', group, groupStatus, 'ML-KEM-1024 required. Hybrid use needs specific NSA guidance.');
    add('cnsa-encryption', cipher, !cipher ? 'unknown' : /AES_256/.test(cipher) ? 'parameter-match' : 'mismatch',
      'Compare negotiated record encryption with AES-256');
    const key = chain[0]?.publicKey;
    add('cnsa-leaf-key', key, !key ? 'unknown' : /^ml-dsa-87$/i.test(key) ? 'parameter-match' :
      /^(rsa|rsa-pss|ec|ed25519|ed448|dsa|ml-dsa-44|ml-dsa-65)$/i.test(key) ? 'mismatch' : 'profile-review',
      'Compare leaf authentication key with ML-DSA-87');
    add('cnsa-handshake-signature', null, 'unknown', 'Negotiated handshake signature unavailable from this backend');
  }
  return rows;
}

