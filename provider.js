import { Resolver } from 'node:dns/promises';
import { BlockList, isIP } from 'node:net';

// Snapshot of https://www.cloudflare.com/ips-v4/ and /ips-v6/ on 2026-12-02.
const cloudflare = new BlockList();
for (const cidr of [
  '173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22',
  '141.101.64.0/18', '108.162.192.0/18', '190.93.240.0/20', '188.114.96.0/20',
  '197.234.240.0/22', '198.41.128.0/17', '162.158.0.0/15', '104.16.0.0/13',
  '104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22', '2400:cb00::/32',
  '2606:4700::/32', '2803:f800::/32', '2405:b500::/32', '2405:8100::/32',
  '2a06:98c0::/29', '2c0f:f248::/32'
]) {
  const [ip, prefix] = cidr.split('/');
  cloudflare.addSubnet(ip, Number(prefix), isIP(ip) === 6 ? 'ipv6' : 'ipv4');
}

const edgeDomains = [
  ['.cloudfront.net', 'aws-cloudfront'],
  ['.azurefd.net', 'azure-front-door'],
  ['.akamaiedge.net', 'akamai'],
  ['.edgekey.net', 'akamai'],
  ['.edgesuite.net', 'akamai']
];

export async function selectProvider(target, override, timeout, dns) {
  if (override) return { providerHint: override, providerSource: 'override' };
  const { peer, status, trusted } = target.baseline;
  const family = isIP(peer);
  if (status !== 'connected' || !trusted || !family) return {};
  const type = family === 6 ? 'ipv6' : 'ipv4';
  if (cloudflare.check(peer, type)) {
    return { providerHint: 'cloudflare', providerSource: 'peer-ip', providerEvidence: peer };
  }
  if (target.resolveAddress || isIP(target.host) || !target.host.includes('.')) return {};

  // Resolve service aliases only through the local resolver. Recheck the peer
  // because hosts-file overrides and split DNS can lead to another listener.
  const resolver = dns ?? new Resolver({ tries: 1, timeout: Math.min(timeout, 1000) });
  const timer = setTimeout(() => resolver.cancel(), Math.min(timeout, 1500));
  try {
    let name = target.host;
    const seen = new Set();
    while (seen.size < 8) {
      name = name.toLowerCase().replace(/\.$/, '');
      if (seen.has(name)) break;
      seen.add(name);
      const edge = edgeDomains.find(([suffix]) => name.endsWith(suffix));
      if (edge) {
        const addresses = family === 6 ? await resolver.resolve6(name) : await resolver.resolve4(name);
        const observed = new BlockList();
        observed.addAddress(peer, type);
        if (addresses.some(ip => observed.check(ip, type))) {
          return { providerHint: edge[1], providerSource: 'dns', providerEvidence: name };
        }
        break;
      }
      const aliases = await resolver.resolveCname(name);
      if (aliases.length !== 1) break;
      [name] = aliases;
    }
  } catch {
    // DNS attribution is optional, including when an alias has rotated.
  } finally {
    clearTimeout(timer);
  }
  return {};
}
