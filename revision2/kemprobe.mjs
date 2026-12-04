// kemprobe.mjs - which TLS 1.3 key-exchange groups do the Fabric nodes accept?
// Usage: node kemprobe.mjs name=host:port:servername [...]     (env: OUT_JSON, SELF_CERT, SELF_KEY)
// For every node and every group, a TLS 1.3 ClientHello offering that one group only is sent (Node's
// OpenSSL). A completed handshake means the server negotiated that group; a handshake failure means it
// does not support it. The client certificate is not checked by the test network's nodes, and the
// server certificate is not verified here (only the key exchange is of interest).
// A local self-test server (SELF_CERT/SELF_KEY, any certificate) first shows which groups the client
// side itself can offer, so a refusal by a node cannot be a limitation of the probe.
import * as tls from 'tls'; import { promises as fs } from 'fs';

const GROUPS = ['X25519', 'P-256', 'P-384', 'X25519MLKEM768', 'SecP256r1MLKEM768', 'SecP384r1MLKEM1024', 'MLKEM768', 'MLKEM1024'];

function probe(host, port, servername, group) {
  return new Promise(resolve => {
    const r = { group, ok: false };
    let s;
    const done = x => { clearTimeout(t); try { s?.destroy(); } catch (e) { /* closed */ } resolve(Object.assign(r, x)); };
    const t = setTimeout(() => done({ error: 'timeout' }), 8000);
    try {
      s = tls.connect({ host, port, servername, ecdhCurve: group, minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3',
                        rejectUnauthorized: false, ALPNProtocols: ['h2'] }, () => {
        let eph = {};
        try { eph = s.getEphemeralKeyInfo() || {}; } catch (e) { /* not available */ }
        done({ ok: true, protocol: s.getProtocol(), cipher: s.getCipher()?.name, ephemeral: eph, alpn: s.alpnProtocol || null });
      });
      s.on('error', e => done({ error: String(e.code || '') + ' ' + String(e.message).slice(0, 200) }));
    } catch (e) { done({ error: 'client: ' + String(e.message).slice(0, 200) }); }
  });
}

const out = { node: process.version, openssl: process.versions.openssl, groups: GROUPS, client_selftest: null, targets: [] };
if (process.env.SELF_CERT && process.env.SELF_KEY) {
  const srv = tls.createServer({ cert: await fs.readFile(process.env.SELF_CERT), key: await fs.readFile(process.env.SELF_KEY),
                                 ecdhCurve: GROUPS.join(':'), minVersion: 'TLSv1.3' }, c => c.end());
  srv.on('tlsClientError', () => {});
  await new Promise(r => srv.listen(0, '127.0.0.1', r));
  const port = srv.address().port, res = [];
  for (const g of GROUPS) res.push(await probe('127.0.0.1', port, 'localhost', g));
  srv.close();
  out.client_selftest = res;
  console.error('self-test (client can offer): ' + res.map(x => `${x.group}=${x.ok ? 'yes' : 'no'}`).join(' '));
}
for (const a of process.argv.slice(2)) {
  const [name, spec] = a.split('=');
  const [host, port, servername] = spec.split(':');
  const res = [];
  for (const g of GROUPS) res.push(await probe(host, Number(port), servername || host, g));
  out.targets.push({ name, host, port: Number(port), servername, results: res });
  console.error(`${name}: ` + res.map(x => `${x.group}=${x.ok ? 'yes' : 'no'}`).join(' '));
}
console.log(JSON.stringify(out, null, 1));
if (process.env.OUT_JSON) await fs.writeFile(process.env.OUT_JSON, JSON.stringify(out, null, 1));
