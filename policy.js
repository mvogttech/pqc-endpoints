export const policySource = 'https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF';
export const revision = 'NSA CNSA 2.0 FAQ v2.2 (October 2026), pp. 7, 28';

export function findings(baseline, profile) {
  const { group, cipher, chain = [] } = baseline;
  const rows = [];
  const add = (rule, observed, status, reason) => rows.push({ rule, observed: observed ?? null, status, reason });
  const hybrid = /^(X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024)$/i.test(group);
  const kem = /^ML-?KEM-?(512|768|1024)$/i.exec(group || '');
  const classical = /^(X25519|X448|prime256v1|secp\d+[rk]1|P-(256|384|521)|ffdhe\d+)$/i.test(group);
  add('key-establishment', group, hybrid ? 'hybrid' : kem ? 'post-quantum' : classical ? 'classical' : 'unknown',
    'Negotiated group on the default connection');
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

