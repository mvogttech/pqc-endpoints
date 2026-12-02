import test from 'node:test';
import assert from 'node:assert/strict';
import { selectProvider } from '../provider.js';
import { remediation } from '../policy.js';

const target = { host: 'api.example.com', baseline: { peer: '192.0.2.9', status: 'connected', trusted: true } };
function via(alias, address = target.baseline.peer) {
  return { resolveCname: async () => [alias], resolve4: async () => [address] };
}

test('provider override wins even for a known Cloudflare peer', async () => {
  for (const peer of ['104.16.132.229', '2606:4700::1']) {
    const edge = { ...target, baseline: { ...target.baseline, peer } };
    const checks = [{ rule: 'cnsa-leaf-key', status: 'mismatch' }];
    const inferred = await selectProvider(edge, undefined, 500);
    assert.equal(inferred.providerSource, 'peer-ip');
    assert.match(remediation(checks, inferred.providerHint, inferred.providerSource)[0].action, /If Cloudflare terminates TLS.*TLS passthrough/);
    const generic = await selectProvider(edge, 'generic', 500);
    assert.deepEqual(generic, { providerHint: 'generic', providerSource: 'override' });
    assert.deepEqual(remediation(checks, generic.providerHint, generic.providerSource), remediation(checks));
    assert.deepEqual(await selectProvider(edge, 'aws-alb', 500), { providerHint: 'aws-alb', providerSource: 'override' });
  }
});

test('DNS attribution requires a service suffix and the actual peer address', async () => {
  for (const [name, provider] of [['d123.cloudfront.net', 'aws-cloudfront'],
    ['site.z01.azurefd.net', 'azure-front-door'], ['api.edgekey.net', 'akamai']]) {
    assert.deepEqual(await selectProvider(target, undefined, 500, via(name)), {
      providerHint: provider, providerSource: 'dns', providerEvidence: name
    });
  }
  for (const dns of [via('site.cloudfront.net.example.com'), via('site.cloudfront.net', '192.0.2.10'),
    via('example.elb.amazonaws.com'), { resolveCname: async () => { throw Error('DNS unavailable'); } }]) {
    assert.deepEqual(await selectProvider(target, undefined, 500, dns), {});
  }
  assert.deepEqual(await selectProvider({ ...target, resolveAddress: target.baseline.peer },
    undefined, 500, via('site.cloudfront.net')), {});
  assert.deepEqual(await selectProvider({ ...target, baseline: { ...target.baseline, trusted: false } },
    undefined, 500, via('site.cloudfront.net')), {});
});
