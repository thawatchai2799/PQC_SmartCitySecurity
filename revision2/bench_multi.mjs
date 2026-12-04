// bench_multi.mjs - the benchmark of bench_night.mjs, but the transactions are signed by many client
// identities in round robin: transaction i is created and signed by identity i mod K.
// Usage: node bench_multi.mjs <n_tx> <concurrency>        (env: IDS_DIR, FABRIC_SAMPLES, OUT_JSON, COND, REP)
// IDS_DIR holds one directory per identity, each with msp/signcerts and msp/keystore (fabric-ca-client enroll -M).
// All identities share one gRPC connection to peer0.org1 (as one city gateway serving many agencies would);
// each has its own Gateway object, so every proposal and envelope carries that identity's certificate.
// Signing is as in bench_night.mjs: ML-DSA signs the message itself (hash.none); a hybrid identity has two
// keys and signs with the ML-DSA one; ECDSA signs the SHA-256 digest.
import * as grpc from '@grpc/grpc-js';
import { connect, hash, signers } from '@hyperledger/fabric-gateway';
import * as crypto from 'crypto'; import { promises as fs } from 'fs'; import * as path from 'path';

const N = Number(process.argv[2] || 2000), CONC = Number(process.argv[3] || 20);
const CH = 'mychannel', CC = 'cityanchor';
const ROOT = process.env.FABRIC_SAMPLES || path.resolve(process.env.HOME, 'fabric-samples');
const ORG = path.join(ROOT, 'test-network/organizations/peerOrganizations/org1.example.com');
const IDS = process.env.IDS_DIR;
if (!IDS) throw new Error('IDS_DIR is not set');
const tls = await fs.readFile(path.join(ORG, 'peers/peer0.org1.example.com/tls/ca.crt'));
const client = new grpc.Client('localhost:7051', grpc.credentials.createSsl(tls), { 'grpc.ssl_target_name_override': 'peer0.org1.example.com' });

const names = (await fs.readdir(IDS)).sort((a, b) => a.localeCompare(b, 'en', { numeric: true }));
const ids = [];
for (const name of names) {
  const msp = path.join(IDS, name, 'msp');
  let certFiles;
  try { certFiles = await fs.readdir(path.join(msp, 'signcerts')); } catch (e) { continue; }
  if (!certFiles.length) continue;
  const cert = await fs.readFile(path.join(msp, 'signcerts', certFiles.sort()[0]));
  const keys = [];
  for (const f of (await fs.readdir(path.join(msp, 'keystore'))).sort()) {
    try { keys.push(crypto.createPrivateKey(await fs.readFile(path.join(msp, 'keystore', f)))); } catch (e) { /* not a key */ }
  }
  if (!keys.length) throw new Error(`no private key for ${name}`);
  const key = keys.find(k => k.asymmetricKeyType.startsWith('ml-dsa')) ?? keys[0];
  const ml = key.asymmetricKeyType.startsWith('ml-dsa');
  const gw = connect({
    client,
    identity: { mspId: 'Org1MSP', credentials: cert },
    ...(ml ? { signer: async (m) => crypto.sign(null, m, key), hash: hash.none } : { signer: signers.newPrivateKeySigner(key) }),
    evaluateOptions: () => ({ deadline: Date.now() + 60000 }),
    endorseOptions: () => ({ deadline: Date.now() + 60000 }),
    submitOptions: () => ({ deadline: Date.now() + 60000 }),
    commitStatusOptions: () => ({ deadline: Date.now() + 120000 }),
  });
  ids.push({ name, gw, contract: gw.getNetwork(CH).getContract(CC), keyType: key.asymmetricKeyType,
             certSha: crypto.createHash('sha256').update(cert).digest('hex').slice(0, 16) });
}
const K = ids.length;
if (K < 2) throw new Error(`expected several identities in ${IDS}, found ${K}`);
if (new Set(ids.map(x => x.certSha)).size !== K) throw new Error('two identities share a certificate');
const KEY_TYPE = [...new Set(ids.map(x => x.keyType))].join('+');
console.error(`identities: ${K} (${KEY_TYPE})`);

const lat = []; let done = 0; const used = new Array(K).fill(0); const t0 = performance.now();
async function worker(w) {
  for (let i = w; i < N; i += CONC) {
    const k = i % K;
    const id = `alert-${Date.now()}-${i}`; const h = crypto.createHash('sha256').update(String(i)).digest('hex');
    const s = performance.now();
    await ids[k].contract.submitTransaction('AnchorAlert', id, 'Transport', 'dt8', h, String(Date.now()));
    lat.push(performance.now() - s); done++; used[k]++;
  }
}
let failed = 0;
async function safeWorker(w) { try { await worker(w); } catch (e) { failed++; console.error('worker', w, e.message); } }
await Promise.all([...Array(CONC).keys()].map(safeWorker));
const wall = (performance.now() - t0) / 1000; lat.sort((a, b) => a - b);
const q = p => lat[Math.floor(p * (lat.length - 1))];
const out = { cond: process.env.COND || '', rep: process.env.REP || '', key_type: KEY_TYPE, n_tx: done, failed_workers: failed, concurrency: CONC, wall_s: wall, tx_per_s: done / wall,
  latency_ms: { mean: lat.reduce((a, b) => a + b, 0) / lat.length, p50: q(.5), p95: q(.95), p99: q(.99) },
  n_identities: K, identities_used: used.filter(x => x > 0).length, tx_per_identity_min: Math.min(...used), tx_per_identity_max: Math.max(...used) };
console.log(JSON.stringify(out, null, 2));
await fs.writeFile(process.env.OUT_JSON || `bench_multi_conc${CONC}.json`, JSON.stringify(out, null, 2));
for (const x of ids) x.gw.close();
client.close();
