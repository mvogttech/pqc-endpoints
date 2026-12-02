# pqc-endpoints

Check whether an endpoint negotiates post-quantum key exchange over TLS. With Node.js 24 or newer, run:

```sh
npx pqc-endpoints scan www.cloudflare.com
```

Sample output from December 2, 2026. The peer address and negotiated parameters can vary.

```text
www.cloudflare.com:443 (104.16.123.96)
NSA/CSS CNSA 2.0   NONCOMPLIANT   (default connection)
Provider hint      cloudflare (peer-ip: 104.16.123.96)
Connection         TLSv1.3  |  Certificate trust: verified

Check                Observed                 Expected     Result
Key exchange         X25519MLKEM768 (hybrid)  ML-KEM-1024  MISMATCH
Encryption           TLS_AES_256_GCM_SHA384   AES-256      MATCH
Certificate key      EC                       ML-DSA-87    MISMATCH
Handshake signature  Unavailable              ML-DSA-87    UNKNOWN

Remediation
  Key exchange: If Cloudflare terminates TLS: Ask Cloudflare whether your visitor-facing edge supports ML-KEM-1024 under the applicable profile. For TLS passthrough: Configure the TLS listener to negotiate ML-KEM-1024 under the applicable profile. Test client support before enforcing it.
  Certificate key: If Cloudflare terminates TLS: Ask Cloudflare whether it can serve an ML-DSA-87 visitor-facing certificate with a chain your clients trust. For TLS passthrough: Provision an ML-DSA-87 server key and certificate on the TLS listener. Verify client support and chain trust.
  The peer IP identifies the network. Confirm where TLS terminates, then rescan the public hostname.
```

Every scan includes a CNSA 2.0 verdict for the default connection. **Noncompliant** means at least one observed parameter conflicts with the profile. **Inconclusive** means the scanner could not establish a mismatch or confirm compliance. A successful separate group probe describes another connection and does not change this verdict. The default report lists each checked parameter with its observed value, expected value, and result. Use `--profile cnsa-2.0` to include the individual checks in structured exports.

## Remediation

The CLI selects remediation per endpoint after a trusted default handshake. It recognizes Cloudflare peers using a bundled snapshot of Cloudflare's [IPv4](https://www.cloudflare.com/ips-v4/) and [IPv6](https://www.cloudflare.com/ips-v6/) ranges. For CloudFront, Azure Front Door, and Akamai it looks for service-specific DNS names or aliases and checks that the service name resolves to the connected IP. The optional DNS lookup is bounded to 1.5 seconds or the configured handshake timeout, whichever is shorter.

Attribution is a hint. Shared infrastructure, flattened aliases, and DNS rotation can leave the provider unknown. The CLI then uses generic listener advice. AWS ALB and Google Cloud load balancers require an explicit hint. With `--resolve`, only the actual peer IP is eligible for automatic attribution.

Use `--provider` to override detection for every target in the invocation. For example, when probing an ALB origin directly, use `--provider aws-alb`. The provider affects remediation only. The report labels an override and identifies the peer IP or DNS name behind an automatic hint.

A Cloudflare peer IP can also serve a TCP proxy that forwards TLS to your listener. Use `--provider generic` for self-managed listener advice and to skip provider detection.

| Provider hint | Where to check |
| --- | --- |
| `aws-alb` | HTTPS listener security policy and listener certificate. CNSA2 interoperability policies offer standalone ML-KEM-1024 with classical fallback. [AWS listener policies](https://docs.aws.amazon.com/elasticloadbalancing/latest/application/describe-ssl-policies.html) |
| `azure-front-door` | Custom domain key exchange policy, TLS policy, and domain certificate. A custom policy can offer the P-384/ML-KEM-1024 hybrid, which needs profile review. Default domains use a fixed Standard policy. [Front Door key exchange policies](https://learn.microsoft.com/en-us/azure/frontdoor/tls-key-exchange-policy) |
| `aws-cloudfront` | Distribution viewer security policy and viewer certificate. The documented viewer PQ groups use ML-KEM-768. [CloudFront viewer TLS](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/secure-connections-supported-viewer-protocols-ciphers.html) |
| `gcp-load-balancer` | Frontend target proxy SSL policy and certificate configuration. [Google Cloud SSL policies](https://docs.cloud.google.com/load-balancing/docs/ssl-policies-concepts) |
| `akamai` | Property Manager PQC Client to Edge behavior and the hostname's edge TLS deployment. [Akamai client-to-edge PQC](https://techdocs.akamai.com/property-mgr/reference/ga-pqc-client-to-edge) |
| `cloudflare` | Visitor-facing TLS and edge certificate capabilities. [Cloudflare PQC support by connection](https://developers.cloudflare.com/ssl/post-quantum-cryptography/pqc-cloudflare-products/) |

Confirmed mismatches receive actions in the terminal report, JSON `remediation` array and CSV `cnsa_remediation` column. Unknown and review-only findings still require evidence.

## Scan a list

Put one endpoint per line in `endpoints.txt`:

```text
api.example.com
gateway.example.com:8443
```

```sh
npx pqc-endpoints scan --file endpoints.txt
npx pqc-endpoints scan --file endpoints.csv --format csv > inventory.csv
```

Text files take one endpoint per line and accept blank lines and whole-line # comments. CSV files use the .csv extension and require a unique endpoint header. Example:

```csv
endpoint,owner,data_sensitivity,confidentiality_period
api.example.com,"Infrastructure, West",high,10 years
https://portal.example.com:8443,Support,internal,30 days
```

Pass DNS names, IPv4 addresses, bracketed IPv6 with ports, bare IPv6, or HTTPS URLs. The default port is 443. URL paths and queries are ignored. Equivalent host/port pairs share a scan and retain their input rows in JSON. Hostnames use SNI. An IP literal measures the listener's default virtual host.

Write IPv4 addresses as four decimal octets without leading zeros. Ambiguous numeric addresses and URLs with an empty authority are rejected before scanning.

Use `--resolve host:port:address` to scan a known origin or load-balancer address. Both handshakes connect to that address and use the input hostname for SNI and certificate verification. Bracket an IPv6 destination, for example `--resolve 'api.example.com:443:[2001:db8::1]'`. Repeat for distinct endpoints. Each override must match an input hostname and port.

## Evidence and scope

```sh
npx pqc-endpoints scan api.example.com gateway.example.com:8443
npx pqc-endpoints scan api.example.com --group MLKEM1024
npx pqc-endpoints scan api.example.com --resolve api.example.com:443:192.0.2.10
npx pqc-endpoints scan --file endpoints.csv --profile cnsa-2.0 --format json
```

Each target gets a fresh default TLS handshake. The report records the resolved peer, SNI, protocol, cipher, negotiated group, available certificate chain with key types and certificate signature algorithms, and Node's trust result. Untrusted certificates can be inventoried and are flagged. The scanner sends no application data. The handshake signature is unknown because the backend does not expose it. A certificate's issuer signature and the list of shared signature algorithms cannot establish which signature authenticated this connection.

By default the scanner checks X25519MLKEM768, using a second handshake only when needed. With `--group NAME` it always attempts a separate TLS 1.3 handshake restricted to that group if the client can offer it. The default handshake still uses Node's configured groups. The probe uses the observed peer address or the explicit override when available. Without either, a DNS retry can reach another listener. An explicit rejection applies to the entire offer. A client-side group error leaves server support unknown.

The inventory profile classifies default key establishment. The optional CNSA profile compares **default-session parameters** for key establishment, record encryption and the leaf certificate key, and reports the unknown handshake signature. A parameter match applies to that field alone. Check JSON for the constrained probe's independent evidence. This measures one observed TLS path and cannot certify an NSS deployment, hardware root, vendor implementation, or firmware. STARTTLS, QUIC and non-TLS protocols are outside its scope.

Rules follow the [NSA/CSS transition announcement](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/) and [CNSA FAQ v2.2](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF), pages 7 and 28. Hybrid ML-KEM-768 is distinguishable from the CNSA ML-KEM-1024 parameter. Hybrid constructions containing ML-KEM-1024 still require protocol-specific review.

## Automation

When a TLS 1.2 connection exposes no named group, the CLI can still identify classical exchanges such as DHE or static RSA from the negotiated cipher suite. JSON preserves the raw group and ephemeral key type alongside `keyExchange`. CSV includes `key_exchange`. A separate probe's peer IP appears on its terminal output line if the default connection had no observed peer or reached another IP.

The default plain-English report describes each connection and explains failures by stage. Use `--format table` for a compact view or `--format json` for structured evidence including failure stage and reason, client versions and CNSA policy revision. Use `--format csv` for one row per input record, including ownership, sensitivity, confidentiality period, observed results, diagnostics and a column per finding. CSV quotes data fields and prefixes spreadsheet formula-like text with an apostrophe. JSON preserves original inventory text.

Concurrency defaults to 4 targets (maximum 32). Each handshake defaults to a 5000 ms deadline, adjustable with `--timeout` up to 120000 ms.

| Exit | Meaning |
| --- | --- |
| 0 | Inventory completed. Inspect individual endpoint results. |
| 1 | Invalid command or input, or fatal execution error. |
| 2 | At least one selected `--fail-on rule=status` finding matched. Repeat the flag to select multiple findings. |
| 3 | `--fail-incomplete` was set and a profile finding was unknown or a probe was inconclusive/unavailable. Takes precedence over 2. |

For example, use `--profile cnsa-2.0 --fail-on cnsa-key-establishment=mismatch`. With this backend the CNSA handshake-signature field is always unknown, so combining that profile with `--fail-incomplete` always yields 3. Use the inventory profile to gate incomplete key-establishment measurements.

## Development

From a checkout, run `npm ci`, then `node cli.js scan www.cloudflare.com`. Run `node cli.js --help` for the available options. The scanner uses Node's linked OpenSSL library. The loopback tests (`npm test`) also require the OpenSSL executable on PATH to generate temporary certificates. Set `PQC_TEST_CLI` to an absolute installed cli.js path to exercise a packed installation.

