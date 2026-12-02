# pqc-endpoints

Check whether an endpoint negotiates post-quantum key exchange over TLS. With Node.js 24 or newer, run:

```sh
npx pqc-endpoints scan www.cloudflare.com
```

Sample output from December 2, 2026. The peer address and negotiated parameters can vary.

```text
www.cloudflare.com:443 (104.16.124.96)
NSA/CSS CNSA 2.0 (observed connection): NONCOMPLIANT. Observed X25519MLKEM768, expected ML-KEM-1024 key establishment. Observed EC, expected an ML-DSA-87 certificate key.
Hybrid key exchange negotiated by default (X25519MLKEM768).
TLSv1.3, TLS_AES_256_GCM_SHA384. Leaf certificate key: EC. Certificate trust: verified.
The TLS handshake signature is unknown because this runtime does not expose it.
X25519MLKEM768 was observed on the default connection.
```

Every scan includes a CNSA 2.0 verdict for the default connection. **Noncompliant** means at least one observed parameter conflicts with the profile. **Inconclusive** means the scanner could not establish a mismatch or confirm compliance. A successful separate group probe describes another connection and does not change this verdict. Use `--profile cnsa-2.0` for the individual checks, including parameter matches and unknowns.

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

