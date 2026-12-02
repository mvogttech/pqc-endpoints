import { readFile } from 'node:fs/promises';
import { isIP } from 'node:net';
import { extname } from 'node:path';
import { parse } from 'csv-parse/sync';

export function endpoint(value) {
  const raw = value.trim();
  const urlForm = /^https:\/\//i.test(raw);
  if (!raw || /[\s\\]/u.test(raw) || (!urlForm && /[/?#]/.test(raw))) {
    throw Error('expected a hostname, host:port, or HTTPS URL');
  }
  const address = isIP(raw) === 6 ? '[' + raw + ']' : raw;
  const authority = urlForm ? raw.slice(8).split(/[/?#]/, 1)[0] : address;
  const parts = /^(\[[^\]]+\]|[^:@%\[\]\x00-\x1f\x7f]+)(?::\d+)?$/u.exec(authority);
  if (!parts) throw Error('expected an explicit host and optional numeric port without credentials');
  const url = new URL(urlForm ? raw : 'https://' + address);
  if (isIP(url.hostname) === 4 && parts[1] !== url.hostname) {
    throw Error('IPv4 addresses must use four decimal octets without leading zeros');
  }
  if (url.username || url.password || !url.hostname || url.port === '0') {
    throw Error('expected a host and port 1–65535 without credentials');
  }
  return { host: url.hostname.replace(/^\[|\]$/g, ''), port: Number(url.port || 443) };
}

export function applyOverrides(targets, entries) {
  const byEndpoint = new Map(targets.map(t => [JSON.stringify([t.host, t.port]), t]));
  for (const entry of entries) {
    const match = /^([^:/?#@\s]+):(\d+):(?:\[([^\[\]\s]+)\]|([\d.]+))$/.exec(entry);
    if (!match) throw Error('--resolve expects hostname:port:IPv4 or hostname:port:[IPv6]');
    const [, hostname, portText, ipv6, ipv4] = match;
    const { host, port } = endpoint(hostname + ':' + portText);
    const ip = ipv6 ?? ipv4;
    if (isIP(host) || isIP(ip) !== (ipv6 ? 6 : 4)) throw Error('--resolve requires a DNS hostname and bare IPv4 or bracketed IPv6');
    const target = byEndpoint.get(JSON.stringify([host, port]));
    if (!target) throw Error('--resolve does not match an input endpoint: ' + entry);
    if (target.resolveAddress && target.resolveAddress !== ip) throw Error('conflicting --resolve entries for ' + host + ':' + port);
    target.resolveAddress = ip;
  }
}

export async function inputs(args, file) {
  const targets = new Map();
  function add(raw, source, metadata = {}) {
    let target;
    try { target = endpoint(raw); } catch (err) { throw Error(source + ': ' + err.message); }
    const key = JSON.stringify(target);
    if (!targets.has(key)) targets.set(key, { ...target, inventory: [] });
    targets.get(key).inventory.push({ source, ...metadata });
  }
  args.forEach((arg, i) => add(arg, 'argument ' + (i + 1)));
  if (file !== undefined) {
    if (file === '') throw Error('--file requires a nonempty path');
    const data = (await readFile(file, 'utf8')).replace(/^\uFEFF/, '');
    if (extname(file).toLowerCase() === '.csv') {
      let header;
      const records = parse(data, { columns(fields) {
        if (!fields.includes('endpoint') || new Set(fields).size !== fields.length) {
          throw Error(file + ': expected unique headers including endpoint');
        }
        header = fields;
        return fields;
      }, skip_empty_lines: true, trim: true, info: true });
      if (!header) throw Error(file + ': missing CSV header');
      for (const { record, info } of records) {
        const { owner, data_sensitivity, confidentiality_period } = record;
        add(record.endpoint, file + ':' + info.lines, { owner, data_sensitivity, confidentiality_period });
      }
    } else {
      data.split(/\r?\n/).forEach((line, i) => {
        if (line.trim() && !line.trim().startsWith('#')) add(line, file + ':' + (i + 1));
      });
    }
  }
  if (!targets.size) throw Error('supply at least one endpoint');
  return [...targets.values()];
}

