#!/usr/bin/env bash
# revision2_run.sh - experiments for the second (minor) revision, on the post-quantum Fabric fork, unattended.
#
#   Phase M  one network per condition (default: all five). On each:
#              M1  2,000 alerts at 20 clients signed by one client identity (User1, the paper's client)
#              M2  NID (default 50) further client identities are registered and enrolled at org1's CA with
#                  the condition's key type; 2,000 more alerts at 20 clients, transaction i signed by
#                  identity i mod NID (tools/bench_multi.mjs)
#              then the block files are compressed one block at a time for the M1 blocks and for the M2
#              blocks separately (tools/blockcomp.py: gzip 6, zstd 3, zstd 3 with a dictionary of every
#              certificate of that part, trained dictionary, a 128 KiB-extent estimate of transparent file
#              system compression, decompression time), and the block files are copied onto a btrfs volume
#              mounted with compress=zstd:3 and with compress-force=zstd:3 and measured with compsize
#              (privileged helper container; skipped with a warning when the kernel cannot mount btrfs)
#              K   which TLS key-exchange groups the peers, the orderer and the CA accept, including
#                  ML-KEM-1024 and SecP384r1MLKEM1024 (tools/kemprobe.mjs); the chaincode link is probed too
#              T5  (ML-DSA-87 only) negative controls with ML-DSA-65 and ML-DSA-44 endorsement signatures
#                  substituted under an ML-DSA-87 certificate (tools/negctl.mjs)
#   Phase W  10 Mbit/s links (default ECDSA and ML-DSA-87; 3 repetitions, shuffled order): on each fresh
#            network 2,000 alerts at 20 clients with and without 10 ms delay and a 10 Mbit/s rate on every
#            node's traffic to the other nodes, in random order (as phase C of the first revision)
#   Phase L  long runs with memory and I/O logging (default ML-DSA-44 to 100,000 alerts, then ECDSA to
#            600,000 alerts, the host-wide ledger size that ML-DSA-44 reaches at 100,000): 50 clients, chunks
#            of 10,000; every 5 s /proc/meminfo (page cache, available memory, dirty pages), /proc/vmstat
#            (major faults, pages read and written, swap) and /proc/stat (I/O wait) are logged, and after
#            every chunk the ledger sizes and docker stats
#
# Usage (inside WSL):
#   bash ~/pqc/revision2_run.sh check     preflight only (a few minutes: builds the btrfs helper image); starts no network
#   bash ~/pqc/revision2_run.sh smoke     every step once with small sizes (about 30 minutes)
#   setsid nohup bash ~/pqc/revision2_run.sh full > ~/pqc/revision2_console.log 2>&1 &     (about 4 hours)
#   Progress: cat ~/pqc/revision2_status.txt      Stop early: touch ~/pqc/STOP_REVISION2
# The packed results are copied to DL (default: the Windows Downloads folder when it can be found).
# It never touches other Fabric networks: everything runs under compose project "pqcnet" in ~/pqc.
# no 'set -u': fabric-samples' envVar.sh reads unset variables (e.g. OVERRIDE_ORG)
MODE=${1:-}
case $MODE in check|smoke|full) ;; *) echo "usage: bash $0 check|smoke|full"; exit 2 ;; esac
if [ "$MODE" = smoke ]; then
  M_CONDS=${M_CONDS-"ecdsa mldsa87"}; M_N=${M_N:-200}; NID=${NID:-50}
  W_CONDS=${W_CONDS-"mldsa87"}; W_REPS=${W_REPS:-1}; W_N=${W_N:-100}
  L_PLAN=${L_PLAN-"mldsa44:2000 ecdsa:2000"}; L_CHUNK=${L_CHUNK:-1000}
  HOURS=${HOURS:-1.5}
else
  M_CONDS=${M_CONDS-"ecdsa mldsa44 mldsa65 mldsa87 hybrid44"}; M_N=${M_N:-2000}; NID=${NID:-50}
  W_CONDS=${W_CONDS-"ecdsa mldsa87"}; W_REPS=${W_REPS:-3}; W_N=${W_N:-2000}
  L_PLAN=${L_PLAN-"mldsa44:100000 ecdsa:600000"}; L_CHUNK=${L_CHUNK:-10000}
  HOURS=${HOURS:-7}
fi
M_CONC=20; W_CONC=20; L_CONC=50
W_DELAY=${W_DELAY:-10ms}; W_RATE=${W_RATE:-10mbit}      # per node egress to the other nodes
NETSHOOT=${NETSHOOT:-nicolaka/netshoot:v0.13}
BTRFS_IMG=pqc-btrfs-helper:1
BENCH_SHA=1431ee5fd622a651be9b0b898f3f0e3f738e0ba808a209b0ea1c22efb2292f6f   # the client of the paper's runs
TN=~/pqc/fabric-samples/test-network; BENCH=~/pqc/cityanchor/bench; CFG=$TN/configtx/configtx.yaml
if [ -z "${DL+x}" ]; then
  DL=""
  for d in /mnt/c/Users/*/Downloads; do
    case $d in */Public/*|*/Default/*|*"/Default User/"*|*/All\ Users/*) continue ;; esac
    [ -d "$d" ] && [ -w "$d" ] && { DL=$d; break; }
  done
fi
OUT=~/pqc/results/revision2_${MODE}_$(date +%Y%m%d_%H%M%S); mkdir -p "$OUT/tools"
LOG=$OUT/progress.log; CSV=$OUT/summary.csv; STATUS=~/pqc/revision2_status.txt; STOPF=~/pqc/STOP_REVISION2
export COMPOSE_PROJECT_NAME=pqcnet PATH=~/pqc/bin:$PATH
START=$(date +%s); END=$(awk -v h="$HOURS" -v n="$START" 'BEGIN{printf "%d", n + h*3600}')
rm -f "$STOPF"
MODIFIED=0     # set to 1 once configtx.yaml or the CA files have been edited; the exit trap then restores them
SAMPLER=""     # pid of the memory / I/O sampler of phase L

log() { echo "[$(date '+%F %T')] $*" | tee -a "$LOG"; }
# Long steps run in the background and are waited for, so that a TERM/INT/HUP is handled at once
# (bash defers traps while a foreground command runs); the exit trap then stops CHILD.
CHILD=""
bgwait() { "$@" & CHILD=$!; wait "$CHILD"; local rc=$?; CHILD=""; return $rc; }

# ---------------------------------------------------------------- progress / ETA
# phase L counts chunks of L_CHUNK alerts (its runs differ in length); M and W count networks
declare -A AVG_GUESS=([M]=600 [W]=480 [L]=75) PH_SECS=([M]=0 [W]=0 [L]=0) PH_DONE=([M]=0 [W]=0 [L]=0) PH_PLAN=([M]=0 [W]=0 [L]=0)
hm() { local s=$1; [ "$s" -lt 0 ] && s=0; printf '%dh %02dm' $((s/3600)) $(((s%3600)/60)); }
progress() {   # $1 = what is happening now
  local now=$(date +%s) p left=0 done=0 plan=0 avg rem eta note=""
  for p in M W L; do
    if [ "${PH_DONE[$p]}" -gt 0 ]; then avg=$(( PH_SECS[$p] / PH_DONE[$p] )); else avg=${AVG_GUESS[$p]}; fi
    rem=$(( PH_PLAN[$p] - PH_DONE[$p] )); [ "$rem" -lt 0 ] && rem=0
    left=$(( left + rem * avg )); done=$(( done + PH_DONE[$p] )); plan=$(( plan + PH_PLAN[$p] ))
  done
  [ "${PH_PLAN[L]}" -gt "${PH_DONE[L]}" ] && left=$(( left + 240 * L_RUNS_LEFT ))   # network start of each long run
  left=$(( left + 90 ))
  local pct=100; [ "$plan" -gt 0 ] && pct=$(( 100 * done / plan ))
  eta=$(( now + left ))
  if [ "$eta" -gt "$END" ]; then eta=$END; left=$(( END - now )); note=" - the ${HOURS} h limit will be reached before all runs finish"; fi
  local line="progress ${pct}% (${done}/${plan} units: networks of M and W, chunks of L) | elapsed $(hm $((now-START))) | remaining ~$(hm $left) | expected finish $(date -d @$eta '+%H:%M (%d/%m)')${note} | now: $1"
  log "$line"
  { echo "last update $(date '+%F %T')"; echo "$line"; echo "results in $OUT"; } > "$STATUS"
}
finish_run() {   # $1 = phase, $2 = start time of the run, $3 = label
  sleep 20
  PH_DONE[$1]=$(( PH_DONE[$1] + 1 )); PH_SECS[$1]=$(( PH_SECS[$1] + $(date +%s) - $2 ))
  progress "finished $3"
}
stop_now() {
  if [ "$(date +%s)" -ge "$END" ]; then log "deadline reached"; return 0; fi
  if [ -f "$STOPF" ]; then log "STOP_REVISION2 found"; return 0; fi
  return 1
}

# ---------------------------------------------------------------- embedded helper files
cat > "$OUT/tools/bench_night.mjs" <<'BENCH_NIGHT_MJS_EOF_R2'
// Benchmark AnchorAlert throughput / latency against the Fabric test-network.
// Usage: node bench.mjs <n_tx> <concurrency>      (default 2000 20)
// Prints JSON: tx_per_s, latency mean/p95/p99 ms, storage of ledger dir (run du separately).
import * as grpc from '@grpc/grpc-js';
import { connect, hash, signers } from '@hyperledger/fabric-gateway';
import * as crypto from 'crypto'; import { promises as fs } from 'fs'; import * as path from 'path';

const N = Number(process.argv[2] || 2000), CONC = Number(process.argv[3] || 20);
const CH = 'mychannel', CC = 'cityanchor';
const ROOT = process.env.FABRIC_SAMPLES || path.resolve(process.env.HOME, 'fabric-samples');
const ORG = path.join(ROOT, 'test-network/organizations/peerOrganizations/org1.example.com');
const certPath = path.join(ORG, 'users/User1@org1.example.com/msp/signcerts');
const keyPath  = path.join(ORG, 'users/User1@org1.example.com/msp/keystore');
const tls = await fs.readFile(path.join(ORG, 'peers/peer0.org1.example.com/tls/ca.crt'));
const client = new grpc.Client('localhost:7051', grpc.credentials.createSsl(tls), { 'grpc.ssl_target_name_override': 'peer0.org1.example.com' });
const cert = await fs.readFile(path.join(certPath, (await fs.readdir(certPath))[0]));
// Night-run change 1: load every key in the keystore; a hybrid identity has two (ECDSA + ML-DSA)
// and signs with the ML-DSA one, so prefer it. A single-key keystore behaves as before.
const keys = [];
for (const f of (await fs.readdir(keyPath)).sort()) {
  try { keys.push(crypto.createPrivateKey(await fs.readFile(path.join(keyPath, f)))); }
  catch (e) { console.error('skip key', f, e.message); }
}
const key = keys.find(k => k.asymmetricKeyType.startsWith('ml-dsa')) ?? keys[0];
const KEY_TYPE = key.asymmetricKeyType;
console.error('client key:', KEY_TYPE, '(keys in keystore:', keys.map(k => k.asymmetricKeyType).join(','), ')');
const gw = connect({
  client,
  identity: { mspId: 'Org1MSP', credentials: cert },
  // Night-run change 2: ML-DSA signs the whole message (the fork does not hash first), so hash.none
  ...(KEY_TYPE.startsWith('ml-dsa') ? { signer: async (m) => crypto.sign(null, m, key), hash: hash.none }
                                    : { signer: signers.newPrivateKeySigner(key) }),
  evaluateOptions: () => ({ deadline: Date.now() + 60000 }),
  endorseOptions: () => ({ deadline: Date.now() + 60000 }),
  submitOptions: () => ({ deadline: Date.now() + 60000 }),
  commitStatusOptions: () => ({ deadline: Date.now() + 120000 }),
});
const contract = gw.getNetwork(CH).getContract(CC);

const lat = []; let done = 0; const t0 = performance.now();
async function worker(w) {
  for (let i = w; i < N; i += CONC) {
    const id = `alert-${Date.now()}-${i}`; const h = crypto.createHash('sha256').update(String(i)).digest('hex');
    const s = performance.now();
    await contract.submitTransaction('AnchorAlert', id, 'Transport', 'dt8', h, String(Date.now()));
    lat.push(performance.now() - s); done++;
  }
}
let failed = 0;
async function safeWorker(w) { try { await worker(w); } catch (e) { failed++; console.error('worker', w, e.message); } }
await Promise.all([...Array(CONC).keys()].map(safeWorker));
const wall = (performance.now() - t0) / 1000; lat.sort((a, b) => a - b);
const q = p => lat[Math.floor(p * (lat.length - 1))];
const out = { cond: process.env.COND || '', rep: process.env.REP || '', key_type: KEY_TYPE, n_tx: done, failed_workers: failed, concurrency: CONC, wall_s: wall, tx_per_s: done / wall,
  latency_ms: { mean: lat.reduce((a, b) => a + b, 0) / lat.length, p50: q(.5), p95: q(.95), p99: q(.99) } };
console.log(JSON.stringify(out, null, 2));
// Night-run change 3: write where the driver says
await fs.writeFile(process.env.OUT_JSON || `bench_result_conc${CONC}.json`, JSON.stringify(out, null, 2));
gw.close(); client.close();
BENCH_NIGHT_MJS_EOF_R2
cat > "$OUT/tools/bench_multi.mjs" <<'BENCH_MULTI_MJS_EOF_R2'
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
BENCH_MULTI_MJS_EOF_R2
cat > "$OUT/tools/negctl.mjs" <<'NEGCTL_MJS_EOF_R2'
// negctl.mjs - negative controls: does the network reject transactions whose signatures are wrong?
//
// Usage: node negctl.mjs                   (env: FABRIC_SAMPLES, COND, OUT_JSON)
//        NEGCTL_SELFTEST=1 node negctl.mjs (offline check of the transaction surgery; no network needed)
//
// Each test endorses one AnchorAlert through the gateway of peer0.org1 with the offline-signing API
// of fabric-gateway, changes one thing, and records where the network stopped it:
//   T0  control: the prepared transaction is decoded, re-encoded unchanged and re-signed by the
//       client -> expected to commit VALID. Run first and last (T0b).
//   T1  client (envelope) signature with one bit flipped -> expected to be refused by the orderer
//   T2  proposal signature with one bit flipped -> expected to be refused by the endorsing peers
//   T3  org1's endorsement signature with one bit flipped -> expected ENDORSEMENT_POLICY_FAILURE
//   T4  org1's endorsement replaced by one that claims Org1MSP but carries peer0.org2's certificate
//       (issued by the org2 CA) and a valid signature by peer0.org2's key -> ENDORSEMENT_POLICY_FAILURE
//   T5  org1's endorsement signature replaced by a valid ML-DSA signature of the other parameter set
//       (ML-DSA-65 on an ML-DSA-44 network, ML-DSA-44 on an ML-DSA-65 network) from a fresh key: a
//       well-formed signature of the wrong length and key -> ENDORSEMENT_POLICY_FAILURE
//                                                                      (conditions mldsa44, mldsa65)
//       On an ML-DSA-87 network (round 2): T5 uses an ML-DSA-65 signature and T5b an ML-DSA-44
//       signature, so that every pure parameter set is covered            (condition mldsa87)
//   T6  org1's endorsement signature replaced by a valid ECDSA signature made with peer0.org1's
//       classical (subject) key, which the hybrid certificate carries -> ENDORSEMENT_POLICY_FAILURE
//                                                                         (condition hybrid44)
// An endorsement signature covers proposal_response_payload || endorser (Fabric's endorser and
// validator); the client signature covers the envelope payload. ML-DSA signs the message itself
// (the fork does not hash first); ECDSA signs its SHA-256 digest with a low-S signature.
// Every forged signature is checked locally before it is sent, so that a rejection can be
// attributed to the property under test and not to a malformed signature.
import * as grpc from '@grpc/grpc-js';
import { connect, hash, signers } from '@hyperledger/fabric-gateway';
import * as crypto from 'crypto'; import { promises as fs } from 'fs'; import * as path from 'path';
import { createRequire } from 'module';

const requireHere = createRequire(import.meta.url);
// fabric-protos is a dependency of fabric-gateway: resolve it from there, whatever the install layout
const protos = createRequire(requireHere.resolve('@hyperledger/fabric-gateway'))('@hyperledger/fabric-protos');
const { common, peer, msp, gateway: gwp } = protos;

// ---------------------------------------------------------------- helpers
async function readKeys(dir) {        // every private key in a keystore (a hybrid identity has two)
  const keys = [];
  for (const f of (await fs.readdir(dir)).sort()) {
    try { keys.push(crypto.createPrivateKey(await fs.readFile(path.join(dir, f)))); } catch (e) { /* not a key */ }
  }
  if (!keys.length) throw new Error(`no private key in ${dir}`);
  return keys;
}
const isMl = k => String(k.asymmetricKeyType).startsWith('ml-dsa');
const signingKey = keys => keys.find(isMl) ?? keys[0];          // a hybrid identity signs with its ML-DSA key
const firstFile = async dir => path.join(dir, (await fs.readdir(dir)).sort()[0]);

// sign / verify a message as Fabric does for this key type
async function signMsg(key, msg) {
  if (isMl(key)) return new Uint8Array(crypto.sign(null, msg, key));
  if (key.asymmetricKeyType === 'ec') return signers.newPrivateKeySigner(key)(crypto.createHash('sha256').update(msg).digest());
  throw new Error(`unsupported key type ${key.asymmetricKeyType}`);
}
function verifyMsg(pub, msg, sig) {
  try {
    if (String(pub.asymmetricKeyType).startsWith('ml-dsa')) return crypto.verify(null, msg, pub, sig);
    return crypto.verify('sha256', msg, pub, sig);
  } catch (e) { return false; }
}
const flipBit = sig => { const s = Uint8Array.from(sig); s[Math.floor(s.length / 2)] ^= 0x01; return s; };
const concat = (a, b) => { const r = new Uint8Array(a.length + b.length); r.set(a, 0); r.set(b, a.length); return r; };
const eq = (a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b)) === 0;
const codeName = c => Object.keys(peer.TxValidationCode).find(k => peer.TxValidationCode[k] === c) ?? String(c);

// ---------------------------------------------------------------- prepared-transaction surgery
// PreparedTransaction{envelope{payload: Payload{header, data: Transaction{actions[0].payload:
//   ChaincodeActionPayload{action: ChaincodeEndorsedAction{proposal_response_payload, endorsements[]}}}}}}
function openTx(bytes) {
  const pt = gwp.PreparedTransaction.deserializeBinary(bytes);
  const env = pt.getEnvelope();
  const payload = common.Payload.deserializeBinary(env.getPayload_asU8());
  const tx = peer.Transaction.deserializeBinary(payload.getData_asU8());
  const actions = tx.getActionsList();
  if (actions.length !== 1) throw new Error(`expected 1 transaction action, found ${actions.length}`);
  const cap = peer.ChaincodeActionPayload.deserializeBinary(actions[0].getPayload_asU8());
  const cea = cap.getAction();
  const ends = cea.getEndorsementsList().map(e => ({ e, id: msp.SerializedIdentity.deserializeBinary(e.getEndorser_asU8()) }));
  return { pt, env, payload, tx, actions, cap, cea, ends, originalPayload: Uint8Array.from(env.getPayload_asU8()) };
}
function closeTx(o) {           // re-encode bottom-up; returns the new (unsigned) PreparedTransaction bytes and payload
  o.cea.setEndorsementsList(o.ends.map(x => x.e));
  o.cap.setAction(o.cea);
  o.actions[0].setPayload(o.cap.serializeBinary());
  o.tx.setActionsList(o.actions);
  o.payload.setData(o.tx.serializeBinary());
  const payloadBytes = o.payload.serializeBinary();
  o.env.setPayload(payloadBytes);
  o.env.setSignature(new Uint8Array(0));
  o.pt.setEnvelope(o.env);
  return { bytes: o.pt.serializeBinary(), payloadBytes };
}
function endorsementOf(o, mspid) {
  const x = o.ends.find(y => y.id.getMspid() === mspid);
  if (!x) throw new Error(`no endorsement by ${mspid} (found: ${o.ends.map(y => y.id.getMspid()).join(',')})`);
  return x;
}
const endorsedMsg = (o, x) => concat(o.cea.getProposalResponsePayload_asU8(), x.e.getEndorser_asU8());
// T5: which other parameter sets substitute the endorsement signature on each pure ML-DSA network
const T5_OTHERS = { 'ml-dsa-44': ['ml-dsa-65'], 'ml-dsa-65': ['ml-dsa-44'], 'ml-dsa-87': ['ml-dsa-65', 'ml-dsa-44'] };
const SIG_BYTES = { 'ml-dsa-44': 2420, 'ml-dsa-65': 3309, 'ml-dsa-87': 4627 };

// the four endorsement tamperings; each changes o in place and returns the local checks
function tamperT3(o) {
  const x = endorsementOf(o, 'Org1MSP');
  const before = x.e.getSignature_asU8();
  x.e.setSignature(flipBit(before));
  return { one_bit_changed: before.length === x.e.getSignature_asU8().length && !eq(before, x.e.getSignature_asU8()) };
}
async function tamperT4(o, org2SignKey) {
  const x1 = endorsementOf(o, 'Org1MSP'), x2 = endorsementOf(o, 'Org2MSP');
  const forged = new msp.SerializedIdentity();
  forged.setMspid('Org1MSP'); forged.setIdBytes(x2.id.getIdBytes_asU8());
  const endorserBytes = forged.serializeBinary();
  const msg = concat(o.cea.getProposalResponsePayload_asU8(), endorserBytes);
  const sig = await signMsg(org2SignKey, msg);
  x1.e.setEndorser(endorserBytes); x1.e.setSignature(sig); x1.id = forged;
  return { forged_signature_valid_for_org2_key: verifyMsg(crypto.createPublicKey(org2SignKey), msg, sig),
           forged_identity_claims_org1_with_org2_certificate: forged.getMspid() === 'Org1MSP' && eq(forged.getIdBytes_asU8(), x2.id.getIdBytes_asU8()) };
}
function tamperT5(o, otherAlg) {
  const x = endorsementOf(o, 'Org1MSP');
  const msg = endorsedMsg(o, x);
  const { publicKey, privateKey } = crypto.generateKeyPairSync(otherAlg);
  const sig = new Uint8Array(crypto.sign(null, msg, privateKey));
  const orig = x.e.getSignature_asU8().length;
  x.e.setSignature(sig);
  return { checks: { substitute_signature_valid_for_its_own_key: crypto.verify(null, msg, publicKey, sig),
                     substitute_signature_length_differs: sig.length !== orig },
           substitute_signature_bytes: sig.length, original_signature_bytes: orig };
}
async function tamperT6(o, p1Keys, p1Cert) {
  const x = endorsementOf(o, 'Org1MSP');
  const msg = endorsedMsg(o, x);
  const ec = p1Keys.find(k => k.asymmetricKeyType === 'ec');
  if (!ec) throw new Error('no classical (EC) key in the peer0.org1 keystore');
  const sig = await signMsg(ec, msg);
  // the classical key must be the certificate's subject key, and the signature must verify with it
  const certPub = new crypto.X509Certificate(p1Cert).publicKey;
  const checks = {
    ec_key_is_certificate_subject_key: eq(certPub.export({ type: 'spki', format: 'der' }), crypto.createPublicKey(ec).export({ type: 'spki', format: 'der' })),
    ecdsa_signature_valid_for_subject_key: verifyMsg(certPub, msg, sig),
    endorser_bytes_are_peer0_org1_certificate: eq(x.id.getIdBytes_asU8(), p1Cert),
  };
  x.e.setSignature(sig);
  return checks;
}

// ================================================================ offline self-test
if (process.env.NEGCTL_SELFTEST) {
  const fails = [];
  const ok = (cond, what) => { if (!cond) fails.push(what); };
  const rnd = n => Uint8Array.from(crypto.randomBytes(n));
  for (const alg of ['ml-dsa-44', 'ml-dsa-65', 'ml-dsa-87', 'ec', 'hybrid']) {
    const gen = a => a === 'ec' ? crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey : crypto.generateKeyPairSync(a).privateKey;
    const sigAlg = alg === 'hybrid' ? 'ml-dsa-44' : alg;
    const k1 = gen(sigAlg), k2 = gen(sigAlg);
    // a self-signed classical certificate stands in for peer0.org1's hybrid certificate in T6
    const cert1 = Buffer.from(`-----BEGIN CERTIFICATE-----\nfake-${alg}-org1\n-----END CERTIFICATE-----\n`);
    const cert2 = Buffer.from(`-----BEGIN CERTIFICATE-----\nfake-${alg}-org2\n-----END CERTIFICATE-----\n`);
    const prp = rnd(700);
    const mkEnd = async (mspid, cert, key) => {
      const id = new msp.SerializedIdentity(); id.setMspid(mspid); id.setIdBytes(cert);
      const e = new peer.Endorsement(); e.setEndorser(id.serializeBinary());
      e.setSignature(await signMsg(key, concat(prp, id.serializeBinary()))); return e;
    };
    const cea = new peer.ChaincodeEndorsedAction(); cea.setProposalResponsePayload(prp);
    cea.setEndorsementsList([await mkEnd('Org1MSP', cert1, k1), await mkEnd('Org2MSP', cert2, k2)]);
    const cap = new peer.ChaincodeActionPayload(); cap.setChaincodeProposalPayload(rnd(300)); cap.setAction(cea);
    const ta = new peer.TransactionAction(); ta.setHeader(rnd(900)); ta.setPayload(cap.serializeBinary());
    const tx = new peer.Transaction(); tx.setActionsList([ta]);
    const hdr = new common.Header(); hdr.setChannelHeader(rnd(120)); hdr.setSignatureHeader(rnd(1000));
    const pl = new common.Payload(); pl.setHeader(hdr); pl.setData(tx.serializeBinary());
    const env = new common.Envelope(); env.setPayload(pl.serializeBinary());
    const pt = new gwp.PreparedTransaction(); pt.setTransactionId('abc'); pt.setEnvelope(env);
    const bytes = pt.serializeBinary();
    // validator view: verify every endorsement of a re-opened transaction
    const verifyAll = (b, keysByMsp) => { const o = openTx(b); return o.ends.map(x => verifyMsg(crypto.createPublicKey(keysByMsp[x.id.getMspid()]), endorsedMsg(o, x), x.e.getSignature_asU8())); };
    const keys = { Org1MSP: k1, Org2MSP: k2 };
    // T0: unchanged round trip is byte-identical and still verifies
    { const o = openTx(bytes); const c = closeTx(o); ok(eq(c.payloadBytes, env.getPayload_asU8()), `${alg} T0 payload not byte-identical`);
      ok(verifyAll(c.bytes, keys).every(Boolean), `${alg} T0 endorsements do not verify`); ok(openTx(c.bytes).pt.getTransactionId() === 'abc', `${alg} T0 txid lost`); }
    // T3
    { const o = openTx(bytes); const ch = tamperT3(o); const c = closeTx(o); const v = verifyAll(c.bytes, keys);
      ok(ch.one_bit_changed && v[0] === false && v[1] === true, `${alg} T3 wrong (${JSON.stringify(ch)} ${v})`); }
    // T4: the forged endorsement claims Org1MSP, carries org2's cert, verifies with org2's key only
    { const o = openTx(bytes); const ch = await tamperT4(o, k2); const c = closeTx(o); const o2 = openTx(c.bytes);
      const f = o2.ends[0]; ok(f.id.getMspid() === 'Org1MSP' && eq(f.id.getIdBytes_asU8(), cert2), `${alg} T4 identity wrong`);
      ok(verifyMsg(crypto.createPublicKey(k2), endorsedMsg(o2, f), f.e.getSignature_asU8()), `${alg} T4 forged sig invalid for org2 key`);
      ok(!verifyMsg(crypto.createPublicKey(k1), endorsedMsg(o2, f), f.e.getSignature_asU8()), `${alg} T4 forged sig valid for org1 key`);
      ok(Object.values(ch).every(v => v === true), `${alg} T4 checks ${JSON.stringify(ch)}`); ok(o2.ends.length === 2, `${alg} T4 endorsement count`); }
    // T5 (ML-DSA conditions)
    for (const other of (T5_OTHERS[alg] ?? [])) {
      const o = openTx(bytes); const t = tamperT5(o, other); const c = closeTx(o);
      ok(Object.values(t.checks).every(v => v === true), `${alg} T5 (${other}) checks ${JSON.stringify(t.checks)}`);
      ok(verifyAll(c.bytes, keys)[0] === false, `${alg} T5 (${other}) substitute verifies under org1 key`);
      ok(t.original_signature_bytes === SIG_BYTES[alg], `${alg} T5 original length ${t.original_signature_bytes}`);
      ok(t.substitute_signature_bytes === SIG_BYTES[other], `${alg} T5 substitute length ${t.substitute_signature_bytes}`);
    }
    // T6 (hybrid): a real classical certificate is needed for the subject-key check
    if (alg === 'hybrid') {
      const ec = gen('ec');
      const selfCert = await selfSignedEcCert(ec);
      if (!selfCert) { console.error('selftest: openssl not available, T6 subject-key check skipped'); }
      else {
        // rebuild org1's endorsement around the real certificate (ML-DSA signature as on a hybrid network)
        const o = openTx(bytes); const x = endorsementOf(o, 'Org1MSP');
        const id = new msp.SerializedIdentity(); id.setMspid('Org1MSP'); id.setIdBytes(selfCert);
        x.e.setEndorser(id.serializeBinary()); x.id = id; x.e.setSignature(await signMsg(k1, endorsedMsg(o, x)));
        const ch = await tamperT6(o, [ec, k1], selfCert); const c = closeTx(o); const o2 = openTx(c.bytes);
        ok(Object.values(ch).every(v => v === true), `hybrid T6 checks ${JSON.stringify(ch)}`);
        ok(!verifyMsg(crypto.createPublicKey(k1), endorsedMsg(o2, o2.ends[0]), o2.ends[0].e.getSignature_asU8()), 'hybrid T6 ECDSA sig verifies as ML-DSA');
      }
    }
    // client signature over the re-encoded payload, as resigned() does
    { const o = openTx(bytes); tamperT3(o); const c = closeTx(o);
      const ck = alg === 'ec' ? gen('ec') : gen(sigAlg); const digest = alg === 'ec' ? crypto.createHash('sha256').update(c.payloadBytes).digest() : c.payloadBytes;
      const sig = alg === 'ec' ? await signers.newPrivateKeySigner(ck)(digest) : new Uint8Array(crypto.sign(null, digest, ck));
      ok(verifyMsg(crypto.createPublicKey(ck), c.payloadBytes, sig), `${alg} client signature over payload does not verify`);
      ok(!verifyMsg(crypto.createPublicKey(ck), c.payloadBytes, flipBit(sig)), `${alg} flipped client signature verifies`); }
  }
  ok(codeName(10) === 'ENDORSEMENT_POLICY_FAILURE' && codeName(0) === 'VALID', 'validation code names');
  console.log(fails.length ? `SELFTEST FAILED: ${fails.join('; ')}` : 'SELFTEST OK');
  process.exit(fails.length ? 1 : 0);
}

async function selfSignedEcCert(ecKey) {      // only for the self-test
  const { execFileSync } = await import('child_process');
  const os = await import('os');
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'negctl-'));
  try {
    await fs.writeFile(path.join(dir, 'k.pem'), ecKey.export({ type: 'pkcs8', format: 'pem' }));
    execFileSync('openssl', ['req', '-new', '-x509', '-key', path.join(dir, 'k.pem'), '-subj', '/CN=selftest', '-days', '1', '-out', path.join(dir, 'c.pem')], { stdio: 'ignore' });
    return await fs.readFile(path.join(dir, 'c.pem'));
  } catch (e) { return null; } finally { await fs.rm(dir, { recursive: true, force: true }); }
}

// ================================================================ network tests
const COND = process.env.COND || '';
const CH = 'mychannel', CC = 'cityanchor';
const ROOT = process.env.FABRIC_SAMPLES || path.resolve(process.env.HOME, 'fabric-samples');
const ORGS = path.join(ROOT, 'test-network/organizations/peerOrganizations');
const O1 = path.join(ORGS, 'org1.example.com'), O2 = path.join(ORGS, 'org2.example.com');

const userMsp = path.join(O1, 'users/User1@org1.example.com/msp');
const clientKey = signingKey(await readKeys(path.join(userMsp, 'keystore')));
const clientCert = await fs.readFile(await firstFile(path.join(userMsp, 'signcerts')));
const clientSigner = isMl(clientKey) ? (m => Promise.resolve(new Uint8Array(crypto.sign(null, m, clientKey))))
                                     : signers.newPrivateKeySigner(clientKey);
const digestOf = payload => isMl(clientKey) ? payload : new Uint8Array(crypto.createHash('sha256').update(payload).digest());

const tls = await fs.readFile(path.join(O1, 'peers/peer0.org1.example.com/tls/ca.crt'));
const client = new grpc.Client('localhost:7051', grpc.credentials.createSsl(tls), { 'grpc.ssl_target_name_override': 'peer0.org1.example.com' });
const gw = connect({
  client,
  identity: { mspId: 'Org1MSP', credentials: clientCert },
  signer: clientSigner,
  ...(isMl(clientKey) ? { hash: hash.none } : {}),
  evaluateOptions: () => ({ deadline: Date.now() + 60000 }),
  endorseOptions: () => ({ deadline: Date.now() + 60000 }),
  submitOptions: () => ({ deadline: Date.now() + 60000 }),
  commitStatusOptions: () => ({ deadline: Date.now() + 120000 }),
});
const contract = gw.getNetwork(CH).getContract(CC);

const p1Keys = await readKeys(path.join(O1, 'peers/peer0.org1.example.com/msp/keystore'));
const p2Keys = await readKeys(path.join(O2, 'peers/peer0.org2.example.com/msp/keystore'));
const p1Cert = await fs.readFile(await firstFile(path.join(O1, 'peers/peer0.org1.example.com/msp/signcerts')));

const results = [];
let seq = 0;
const newProposal = test => contract.newProposal('AnchorAlert', {
  arguments: [`neg-${COND}-${test}-${Date.now()}-${seq++}`, 'Transport', 'dt8', crypto.createHash('sha256').update(test).digest('hex'), String(Date.now())],
});
const errText = e => {
  const parts = [e?.message ?? String(e)];
  for (const d of e?.details ?? []) parts.push(`[${d.mspId ?? ''}@${d.address ?? ''}] ${d.message ?? ''}`);
  return parts.join(' | ').slice(0, 1500);
};

async function runTest(test, description, expected, build) {
  const r = { cond: COND, test, description, expected, stage: null, code: null, code_name: null, error: null, checks: {} };
  const t0 = performance.now();
  try {
    const signed = await build(r);       // a signed Transaction, or null when the test ended earlier
    if (signed) {
      let submitted = null;
      try { submitted = await signed.submit(); }
      catch (e) { r.stage = 'submit'; r.error = errText(e); }
      if (submitted) {
        const st = await submitted.getStatus();
        r.stage = 'commit'; r.code = st.code; r.code_name = codeName(st.code); r.block = String(st.blockNumber ?? '');
      }
    }
  } catch (e) { if (!r.stage) { r.stage = 'driver'; r.error = errText(e); } }
  r.ms = Math.round(performance.now() - t0);
  const checksOk = Object.values(r.checks).every(v => v === true);
  if (expected === 'VALID') r.pass = r.stage === 'commit' && r.code === peer.TxValidationCode.VALID && r.checks.endorsements === true;
  else if (expected === 'refused at submit (orderer)') r.pass = r.stage === 'submit' && /FORBIDDEN|BAD_REQUEST/.test(r.error ?? '');
  else if (expected === 'refused at endorsement') r.pass = r.stage === 'endorse' && /access denied|signature|creator|identity/i.test(r.error ?? '');
  else r.pass = r.stage === 'commit' && r.code_name === expected && checksOk;
  r.committed_valid = r.stage === 'commit' && r.code === peer.TxValidationCode.VALID;
  results.push(r);
  console.error(`${test}: stage=${r.stage} code=${r.code_name ?? '-'} pass=${r.pass}${r.error ? ' error=' + r.error.slice(0, 200) : ''}`);
}

async function endorsed(r, test) {      // endorse normally; return the opened prepared transaction
  try { const t = await newProposal(test).endorse(); return openTx(t.getBytes()); }
  catch (e) { r.stage = 'endorse'; r.error = errText(e); throw e; }
}
async function resigned(o, sigTransform = s => s) {
  const { bytes, payloadBytes } = closeTx(o);
  const sig = await clientSigner(digestOf(payloadBytes));
  return gw.newSignedTransaction(bytes, sigTransform(sig));
}

async function T0(name) {
  await runTest(name, 'control: decoded, re-encoded unchanged and re-signed by the client', 'VALID', async r => {
    const o = await endorsed(r, name);
    r.checks.endorsements = o.ends.length === 2;
    const o2 = openTx(o.pt.serializeBinary());
    const { payloadBytes } = closeTx(o2);
    r.checks.reencoding_byte_identical = eq(o.originalPayload, payloadBytes);      // informational
    return resigned(openTx(o.pt.serializeBinary()));
  });
}

await T0('T0');
await runTest('T1', 'client (envelope) signature with one bit flipped', 'refused at submit (orderer)', async r => {
  const o = await endorsed(r, 'T1');
  return resigned(o, flipBit);
});
await runTest('T2', 'proposal signature with one bit flipped', 'refused at endorsement', async r => {
  const unsigned = newProposal('T2');
  const sig = await clientSigner(unsigned.getDigest());
  try { await gw.newSignedProposal(unsigned.getBytes(), flipBit(sig)).endorse(); }
  catch (e) { r.stage = 'endorse'; r.error = errText(e); return null; }
  r.stage = 'endorsed'; return null;      // the endorsement was accepted: the test fails
});
await runTest('T3', "org1's endorsement signature with one bit flipped", 'ENDORSEMENT_POLICY_FAILURE', async r => {
  const o = await endorsed(r, 'T3');
  Object.assign(r.checks, tamperT3(o));
  return resigned(o);
});
await runTest('T4', "endorsement claiming Org1MSP with peer0.org2's certificate (org2 CA) and a valid org2 signature",
  'ENDORSEMENT_POLICY_FAILURE', async r => {
  const o = await endorsed(r, 'T4');
  Object.assign(r.checks, await tamperT4(o, signingKey(p2Keys)));
  return resigned(o);
});
const T5_ALG = { mldsa44: 'ml-dsa-44', mldsa65: 'ml-dsa-65', mldsa87: 'ml-dsa-87' }[COND];
for (const [k, other] of (T5_OTHERS[T5_ALG] ?? []).entries()) {
  const name = k === 0 ? 'T5' : 'T5b';
  await runTest(name, `org1's endorsement signature replaced by a valid ${other} signature from a fresh key`,
    'ENDORSEMENT_POLICY_FAILURE', async r => {
    const o = await endorsed(r, name);
    const t = tamperT5(o, other);
    Object.assign(r.checks, t.checks); r.substitute_signature_bytes = t.substitute_signature_bytes; r.original_signature_bytes = t.original_signature_bytes;
    return resigned(o);
  });
}
if (COND === 'hybrid44') {
  await runTest('T6', "org1's endorsement signature replaced by a valid ECDSA signature with peer0.org1's classical (subject) key",
    'ENDORSEMENT_POLICY_FAILURE', async r => {
    const o = await endorsed(r, 'T6');
    Object.assign(r.checks, await tamperT6(o, p1Keys, p1Cert));
    return resigned(o);
  });
}
await T0('T0b');

const summary = { cond: COND, client_key: clientKey.asymmetricKeyType, endorser_keys_org1: p1Keys.map(k => k.asymmetricKeyType),
  tests: results.length, passed: results.filter(r => r.pass).length, results };
console.log(JSON.stringify(summary, null, 1));
await fs.writeFile(process.env.OUT_JSON || 'negctl.json', JSON.stringify(summary, null, 1));
gw.close(); client.close();
NEGCTL_MJS_EOF_R2
cat > "$OUT/tools/kemprobe.mjs" <<'KEMPROBE_MJS_EOF_R2'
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
KEMPROBE_MJS_EOF_R2
cat > "$OUT/tools/blockcomp.py" <<'BLOCKCOMP_PY_EOF_R2'
"""Compression of a Fabric peer block file one block at a time, with and without a dictionary.

Usage: python3 blockcomp.py blockfile_000000 [more block files of the same ledger]
                            [--min-block N] [--max-block M] [--json out.json]
                            --certs cert1.pem [cert2.pem ...]      (--certs last)

Round 2 additions: --min-block/--max-block keep only the blocks numbered N..M (a part of a ledger
written in one phase); "extents_128k" estimates btrfs/ZFS-style transparent compression (zstd 3 on
each 128 KiB piece of the stored records, rounded up to 4 KiB, stored raw when that is not smaller),
for the selected records and for the whole files; "decompress" times the decompression of every
selected block with and without the certificate dictionary (one zstd process over files in a
temporary directory, so it includes small-file overhead and is an upper bound).

The peer stores each block as [varint length][serialized block]. A block is the unit a peer reads
back during validation, state recovery and block delivery, so this tool compresses every block on
its own (configuration-only blocks are left out, as in the whole-file estimate of the paper):
  gzip6        gzip level 6 (Python standard library), per block
  zstd3        zstd level 3, per block, no dictionary
  zstd3_certs  zstd level 3, per block, with a raw-content dictionary made of the PEM certificates
               given with --certs (the identities that every transaction repeats); every block is
               decompressed again and compared with the original
  zstd3_trained  zstd level 3 with a dictionary trained (zstd --train) on the first half of the
               transaction blocks, measured on the second half only, next to zstd3 on the same half
It also reports the whole-file zstd 3 of the same transaction blocks for reference, and how often
each certificate occurs in them. Requires the zstd command.
"""
import gzip
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile


def varint(b, i):
    r = s = 0
    while True:
        c = b[i]
        r |= (c & 0x7F) << s
        i += 1
        if not c & 0x80:
            return r, i
        s += 7


def fields(b):
    i, n = 0, len(b)
    while i < n:
        key, i = varint(b, i)
        f, wt = key >> 3, key & 7
        if wt == 0:
            v, i = varint(b, i)
        elif wt == 2:
            ln, i = varint(b, i)
            v = b[i:i + ln]
            i += ln
        elif wt == 1:
            v = b[i:i + 8]
            i += 8
        elif wt == 5:
            v = b[i:i + 4]
            i += 4
        else:
            raise ValueError(f"wire type {wt}")
        yield f, wt, v


def endorser_txs(blk):
    """Number of ENDORSER_TRANSACTION envelopes in a serialized block (Fabric block_serialization.go)."""
    i = 0
    _, i = varint(blk, i)                               # block number
    ln, i = varint(blk, i)
    i += ln                                             # data hash
    ln, i = varint(blk, i)
    i += ln                                             # previous hash
    ntx, i = varint(blk, i)
    n = 0
    for _ in range(ntx):
        ln, i = varint(blk, i)
        env = blk[i:i + ln]
        i += ln
        for f, wt, payload in fields(env):
            if f == 1 and wt == 2:
                for pf, pwt, hdr in fields(payload):
                    if pf == 1 and pwt == 2:
                        for hf, hwt, ch in fields(hdr):
                            if hf == 1 and hwt == 2:
                                for cf, cwt, cv in fields(ch):
                                    if cf == 1 and cwt == 0 and cv == 3:
                                        n += 1
    return n


def blocks_of(paths):
    out = []
    for p in paths:
        b = open(p, "rb").read()
        i = 0
        while i < len(b):
            ln, j = varint(b, i)
            out.append((b[j:j + ln], b[i:j + ln]))      # (block, stored record = length prefix + block)
            i = j + ln
    return out


def block_number(blk):
    return varint(blk, 0)[0]


EXTENT, SECTOR = 128 * 1024, 4096


def extents_estimate(data):
    """btrfs-style transparent compression of a byte stream: zstd 3 per 128 KiB piece, 4 KiB sectors."""
    up = lambda n: -(-n // SECTOR) * SECTOR
    disk = raw_disk = 0
    for k in range(0, len(data), EXTENT):
        piece = data[k:k + EXTENT]
        r = up(len(piece))
        c = up(len(zstd(piece)))
        raw_disk += r
        disk += c if c < r else r
    return {"bytes": len(data), "raw_on_disk": raw_disk, "compressed_on_disk": disk,
            "saving_pct": round(100 * (1 - disk / raw_disk), 1) if raw_disk else None}


def time_decompress(txb, dict_path, tmp):
    """Seconds to decompress every block (one zstd process), without and with the certificate dictionary."""
    import time
    res = {}
    for label, extra in (("zstd3", []), ("zstd3_certs", ["-D", dict_path])):
        d = os.path.join(tmp, "dec_" + label)
        os.mkdir(d)
        names = []
        for k, (b, _) in enumerate(txb):
            p = os.path.join(d, f"b{k:06d}.zst")
            with open(p, "wb") as f:
                f.write(zstd(b, *extra))
            names.append(p)
        best = None
        for _ in range(3):
            for p in names:
                if os.path.exists(p[:-4]):
                    os.remove(p[:-4])
            t = time.perf_counter()
            subprocess.run(["zstd", "-d", "-q", "-f", *extra, "--", *names], check=True, capture_output=True)
            t = time.perf_counter() - t
            best = t if best is None else min(best, t)
        for k, (b, _) in enumerate(txb):
            if open(names[k][:-4], "rb").read() != b:
                raise SystemExit("decompression check failed")
        res[label] = {"seconds_all_blocks": round(best, 4), "us_per_block": round(1e6 * best / len(txb), 1)}
    return res


def zstd(data, *extra):
    return subprocess.run(["zstd", "-3", "-c", "-q", *extra], input=data, capture_output=True, check=True).stdout


def unzstd(data, *extra):
    return subprocess.run(["zstd", "-d", "-c", "-q", *extra], input=data, capture_output=True, check=True).stdout


def main(argv):
    args = list(argv)
    out = None
    if "--json" in args:
        out = args[args.index("--json") + 1]
        del args[args.index("--json"):args.index("--json") + 2]
    lo = hi = None
    for opt in ("--min-block", "--max-block"):
        if opt in args:
            k = args.index(opt)
            v = int(args[k + 1])
            del args[k:k + 2]
            if opt == "--min-block":
                lo = v
            else:
                hi = v
    certs = []
    if "--certs" in args:
        k = args.index("--certs")
        certs = args[k + 1:]
        args = args[:k]
    files = args
    if not shutil.which("zstd"):
        raise SystemExit("the zstd command is required")
    records = blocks_of(files)
    whole_files = b"".join(open(f, "rb").read() for f in files)
    sel = [(b, r) for b, r in records if (lo is None or block_number(b) >= lo) and (hi is None or block_number(b) <= hi)]
    blocks = [b for b, _ in sel]
    txb = [(b, endorser_txs(b)) for b in blocks]
    txb = [(b, n) for b, n in txb if n > 0]
    ntx = sum(n for _, n in txb)
    if not txb:
        raise SystemExit("no transaction blocks")
    raw = sum(len(b) for b, _ in txb)
    nums = [block_number(b) for b in blocks]
    res = {"files": [os.path.basename(f) for f in files], "block_range": [min(nums), max(nums)] if nums else None,
           "blocks_in_files": len(records), "blocks_total": len(blocks), "transaction_blocks": len(txb),
           "transactions": ntx, "raw_bytes": raw, "zstd_version": subprocess.run(["zstd", "-V"], capture_output=True, text=True).stdout.strip()}

    # certificate dictionary (raw content: the PEM files as they appear in the identities)
    pems, seen = [], set()
    for c in certs:
        d = open(c, "rb").read()
        h = hashlib.sha256(d).hexdigest()
        if h not in seen:
            seen.add(h)
            pems.append((os.path.basename(c), d))
    allraw = b"".join(b for b, _ in txb)
    res["certificates"] = [{"file": n, "bytes": len(d), "occurrences_in_transaction_blocks": allraw.count(d)} for n, d in pems]
    occ = [c["occurrences_in_transaction_blocks"] for c in res["certificates"]]
    res["certificates_summary"] = {"count": len(pems), "occurring": sum(1 for x in occ if x), "occurrences_total": sum(occ)}
    tmp = tempfile.mkdtemp(prefix="blockcomp-")
    try:
        dict_path = os.path.join(tmp, "certs.dict")
        with open(dict_path, "wb") as f:
            f.write(b"".join(d for _, d in pems))
        res["cert_dictionary_bytes"] = os.path.getsize(dict_path)

        g = z = zd = 0
        for b, _ in txb:
            g += len(gzip.compress(b, 6))
            z += len(zstd(b))
            if pems:
                c = zstd(b, "-D", dict_path)
                if unzstd(c, "-D", dict_path) != b:
                    raise SystemExit("round trip with the certificate dictionary failed")
                zd += len(c)
        per = {"gzip6": g, "zstd3": z}
        if pems:
            per["zstd3_certs"] = zd
        res["per_block"] = {k: {"bytes": v, "saving_pct": round(100 * (1 - v / raw), 1), "bytes_per_tx": round(v / ntx, 1)} for k, v in per.items()}
        res["raw_bytes_per_tx"] = round(raw / ntx, 1)
        whole = len(zstd(allraw))
        res["whole_file_zstd3"] = {"bytes": whole, "saving_pct": round(100 * (1 - whole / raw), 1), "bytes_per_tx": round(whole / ntx, 1)}

        # trained dictionary: train on the first half of the transaction blocks, measure on the second half
        half = len(txb) // 2
        train, test = txb[:half], txb[half:]
        tr = {"train_blocks": len(train), "test_blocks": len(test)}
        if len(train) >= 8:
            sdir = os.path.join(tmp, "samples")
            os.mkdir(sdir)
            for k, (b, _) in enumerate(train):
                with open(os.path.join(sdir, f"b{k:05d}"), "wb") as f:
                    f.write(b)
            tdict = os.path.join(tmp, "trained.dict")
            p = subprocess.run(["zstd", "--train", "-q", "-o", tdict] + [os.path.join(sdir, x) for x in sorted(os.listdir(sdir))],
                               capture_output=True, text=True)
            if p.returncode == 0 and os.path.exists(tdict):
                traw = sum(len(b) for b, _ in test)
                tz = tzd = 0
                for b, _ in test:
                    tz += len(zstd(b))
                    c = zstd(b, "-D", tdict)
                    if unzstd(c, "-D", tdict) != b:
                        raise SystemExit("round trip with the trained dictionary failed")
                    tzd += len(c)
                tr.update({"dictionary_bytes": os.path.getsize(tdict), "test_raw_bytes": traw,
                           "zstd3_bytes": tz, "zstd3_saving_pct": round(100 * (1 - tz / traw), 1),
                           "zstd3_trained_bytes": tzd, "zstd3_trained_saving_pct": round(100 * (1 - tzd / traw), 1)})
            else:
                tr["error"] = (p.stderr or p.stdout).strip()[-400:]
        else:
            tr["error"] = "too few transaction blocks to train a dictionary"
        res["trained_dictionary"] = tr

        # transparent file-system compression (btrfs/ZFS style), no dictionary
        txset = {id(b) for b, _ in txb}
        stored_sel = b"".join(r for b, r in sel if id(b) in txset)
        res["extents_128k"] = {"transaction_records": extents_estimate(stored_sel), "whole_files": extents_estimate(whole_files)}
        if pems:
            res["decompress"] = time_decompress(txb, dict_path, tmp)
            # in-process timing (Node's libzstd binding), when node supports zstd dictionaries
            zt = os.path.join(os.path.dirname(os.path.abspath(__file__)), "zstdtime.mjs")
            if shutil.which("node") and os.path.exists(zt):
                fr = os.path.join(tmp, "frames.bin")
                with open(fr, "wb") as f:
                    for b, _ in txb:
                        f.write(len(b).to_bytes(4, "big") + b)
                p = subprocess.run(["node", zt, fr, dict_path], capture_output=True, text=True)
                try:
                    res["inprocess_zstd"] = json.loads(p.stdout)
                except ValueError:
                    res["inprocess_zstd"] = {"error": (p.stderr or p.stdout).strip()[-300:]}
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print(json.dumps(res, indent=1))
    if out:
        with open(out, "w") as f:
            json.dump(res, f, indent=1)
    return res


if __name__ == "__main__":
    main(sys.argv[1:])
BLOCKCOMP_PY_EOF_R2
cat > "$OUT/tools/zstdtime.mjs" <<'ZSTDTIME_MJS_EOF_R2'
// zstdtime.mjs - in-process zstd 3 timing per block, without and with a raw-content dictionary.
// Usage: node zstdtime.mjs <frames file> <dictionary file>     prints JSON
// The frames file holds the blocks as [4-byte big-endian length][block] records (written by blockcomp.py).
// Node's zlib zstd (libzstd); every block is compressed and decompressed on its own, the best of 5 passes.
import * as zlib from 'zlib'; import { readFileSync } from 'fs';
const buf = readFileSync(process.argv[2]), dict = readFileSync(process.argv[3]);
const blocks = [];
for (let i = 0; i < buf.length;) { const n = buf.readUInt32BE(i); blocks.push(buf.subarray(i + 4, i + 4 + n)); i += 4 + n; }
const P = { params: { [zlib.constants.ZSTD_c_compressionLevel]: 3 } };
const out = { node: process.version, blocks: blocks.length, raw_bytes: blocks.reduce((a, b) => a + b.length, 0) };
for (const [label, opt] of [['zstd3', {}], ['zstd3_certs', { dictionary: dict }]]) {
  const comp = blocks.map(b => zlib.zstdCompressSync(b, { ...P, ...opt }));
  blocks.forEach((b, k) => { if (!zlib.zstdDecompressSync(comp[k], opt).equals(b)) throw new Error('round trip failed'); });
  let bc = Infinity, bd = Infinity;
  for (let r = 0; r < 5; r++) {
    let t = process.hrtime.bigint(); for (const b of blocks) zlib.zstdCompressSync(b, { ...P, ...opt }); bc = Math.min(bc, Number(process.hrtime.bigint() - t));
    t = process.hrtime.bigint(); for (const c of comp) zlib.zstdDecompressSync(c, opt); bd = Math.min(bd, Number(process.hrtime.bigint() - t));
  }
  out[label] = { bytes: comp.reduce((a, c) => a + c.length, 0), compress_us_per_block: +(bc / 1e3 / blocks.length).toFixed(1),
                 decompress_us_per_block: +(bd / 1e3 / blocks.length).toFixed(1),
                 decompress_mb_per_s: +(out.raw_bytes / (bd / 1e9) / 1e6).toFixed(0) };
}
console.log(JSON.stringify(out));
ZSTDTIME_MJS_EOF_R2
cat > "$OUT/tools/summarize2.py" <<'SUMMARIZE2_PY_EOF_R2'
"""Summary tables of a second-revision run (revision2_run.sh): phase M (many client identities,
per-block compression, btrfs, TLS key-exchange groups, T5 under ML-DSA-87), phase W (10 Mbit/s links)
and phase L (long runs with memory and I/O counters).

Usage: python3 summarize2.py <results directory>
Standard library only. Means carry 95% confidence intervals from the t distribution.
"""
import csv
import glob
import json
import math
import os
import re
import statistics
import sys

CONDS = ["ecdsa", "mldsa44", "mldsa65", "mldsa87", "hybrid44"]


def order(conds):
    return sorted(conds, key=lambda c: (CONDS.index(c) if c in CONDS else 99, c))


def table(header, rows):
    w = [max(len(str(x)) for x in col) for col in zip(header, *rows)] if rows else [len(h) for h in header]
    line = lambda r: "  ".join(str(x).ljust(n) for x, n in zip(r, w))
    return "\n".join([line(header), line(["-" * n for n in w])] + [line(r) for r in rows])


def num(x):
    try:
        return float(x)
    except (TypeError, ValueError):
        return None


def load(p):
    try:
        return json.load(open(p))
    except (OSError, ValueError):
        return None


# ---------------------------------------------------------------- t distribution (two-sided p, CI)
def betacf(a, b, x):
    qab, qap, qam = a + b, a + 1, a - 1
    c, d = 1.0, 1 - qab * x / qap
    d = 1 / (d if abs(d) > 1e-300 else 1e-300)
    h = d
    for m in range(1, 300):
        m2 = 2 * m
        aa = m * (b - m) * x / ((qam + m2) * (a + m2))
        d = 1 + aa * d
        d = 1 / (d if abs(d) > 1e-300 else 1e-300)
        c = 1 + aa / c if abs(c) > 1e-300 else 1e300
        h *= d * c
        aa = -(a + m) * (qab + m) * x / ((a + m2) * (qap + m2))
        d = 1 + aa * d
        d = 1 / (d if abs(d) > 1e-300 else 1e-300)
        c = 1 + aa / c if abs(c) > 1e-300 else 1e300
        de = d * c
        h *= de
        if abs(de - 1) < 1e-12:
            break
    return h


def ibeta(a, b, x):
    if x <= 0:
        return 0.0
    if x >= 1:
        return 1.0
    lb = math.lgamma(a + b) - math.lgamma(a) - math.lgamma(b) + a * math.log(x) + b * math.log(1 - x)
    if x < (a + 1) / (a + b + 2):
        return math.exp(lb) * betacf(a, b, x) / a
    return 1 - math.exp(lb) * betacf(b, a, 1 - x) / b


def t_p(t, df):
    return ibeta(df / 2, 0.5, df / (df + t * t))


def t_crit(df):
    lo, hi = 0.0, 100.0
    for _ in range(100):
        mid = (lo + hi) / 2
        if t_p(mid, df) > 0.05:
            lo = mid
        else:
            hi = mid
    return (lo + hi) / 2


def ci(xs):
    xs = [x for x in xs if x is not None]
    if not xs:
        return None, None, 0
    m = statistics.fmean(xs)
    if len(xs) < 2:
        return m, None, len(xs)
    return m, t_crit(len(xs) - 1) * statistics.stdev(xs) / math.sqrt(len(xs)), len(xs)


def fmt(m, h, d=1):
    if m is None:
        return "-"
    return f"{m:.{d}f}" + (f" ± {h:.{d}f}" if h is not None else "")


def ols(xs, ys):
    n = len(xs)
    if n < 3:
        return None
    mx, my = statistics.fmean(xs), statistics.fmean(ys)
    sxx = sum((x - mx) ** 2 for x in xs)
    sxy = sum((x - mx) * (y - my) for x, y in zip(xs, ys))
    b = sxy / sxx
    res = [y - (my + b * (x - mx)) for x, y in zip(xs, ys)]
    s2 = sum(r * r for r in res) / (n - 2)
    se = math.sqrt(s2 / sxx) if s2 > 0 else 0.0
    t = b / se if se > 0 else float("inf")
    return {"slope": b, "se": se, "t": t, "p": t_p(abs(t), n - 2) if se > 0 else 0.0, "n": n}


def pearson(xs, ys):
    if len(xs) < 3:
        return None
    mx, my = statistics.fmean(xs), statistics.fmean(ys)
    sx = math.sqrt(sum((x - mx) ** 2 for x in xs))
    sy = math.sqrt(sum((y - my) ** 2 for y in ys))
    if sx == 0 or sy == 0:
        return None
    r = sum((x - mx) * (y - my) for x, y in zip(xs, ys)) / (sx * sy)
    n = len(xs)
    t = r * math.sqrt((n - 2) / max(1e-12, 1 - r * r))
    return r, t_p(abs(t), n - 2)


def compsize(path):
    """{option: {'perc': %, 'disk': B, 'uncompressed': B}} from the TOTAL lines of compsize -b."""
    out, cur = {}, None
    try:
        for line in open(path):
            if line.startswith("== "):
                cur = line[3:].strip()
            m = re.match(r"TOTAL\s+(\d+)%\s+(\d+)\s+(\d+)\s+(\d+)", line)
            if m and cur:
                out[cur] = {"perc": int(m.group(1)), "disk": int(m.group(2)), "uncompressed": int(m.group(3)), "referenced": int(m.group(4))}
    except OSError:
        pass
    return out


def main(out):
    rows = list(csv.DictReader(open(os.path.join(out, "summary.csv")))) if os.path.exists(os.path.join(out, "summary.csv")) else []
    parts = []

    # ================================================================ phase M
    mconds = order({os.path.basename(p) for p in glob.glob(os.path.join(out, "M", "*"))})
    if mconds:
        t = []
        for c in mconds:
            r1 = [r for r in rows if r["exp"] == "M1" and r["cond"] == c]
            r2 = [r for r in rows if r["exp"] == "M2" and r["cond"] == c]
            a = num(r1[0]["tx_per_s"]) if r1 else None
            b = num(r2[0]["tx_per_s"]) if r2 else None
            t.append([c, fmt(a, None), r1[0]["p50_ms"] if r1 else "-", fmt(b, None), r2[0]["p50_ms"] if r2 else "-",
                      r2[0]["n_identities"] if r2 else "-", f"{b / a:.2f}" if a and b else "-"])
        parts.append("Phase M throughput, 20 clients (M1 one client identity, then M2 many identities in round robin on the same network)\n"
                     + table(["cond", "M1 tx/s", "M1 p50 ms", "M2 tx/s", "M2 p50 ms", "identities", "M2/M1"], t))

        t = []
        for c in mconds:
            for lab, f in (("one identity", "blockcomp_single.json"), ("many identities", "blockcomp_multi.json")):
                d = load(os.path.join(out, "M", c, f))
                if not d:
                    t.append([c, lab] + ["-"] * 12)
                    continue
                pb = d["per_block"]
                tr = d.get("trained_dictionary", {})
                ex = d.get("extents_128k", {}).get("transaction_records", {})
                dc = d.get("decompress", {})
                cs = d.get("certificates_summary", {})
                t.append([c, lab, d["transactions"], d["raw_bytes_per_tx"],
                          f"-{pb['gzip6']['saving_pct']}%", f"-{pb['zstd3']['saving_pct']}%",
                          f"-{pb['zstd3_certs']['saving_pct']}%" if "zstd3_certs" in pb else "-",
                          f"-{tr.get('zstd3_trained_saving_pct')}%" if tr.get("zstd3_trained_saving_pct") is not None else "-",
                          f"-{ex.get('saving_pct')}%" if ex else "-",
                          f"{d.get('cert_dictionary_bytes', '-')}/{cs.get('count', '-')}",
                          f"{pb['zstd3_certs']['bytes_per_tx']:.0f}" if "zstd3_certs" in pb else "-",
                          f"{dc.get('zstd3', {}).get('us_per_block', '-')}/{dc.get('zstd3_certs', {}).get('us_per_block', '-')}",
                          "{}/{}".format(ip.get("zstd3", {}).get("decompress_us_per_block", "-"), ip.get("zstd3_certs", {}).get("decompress_us_per_block", "-"))
                          if (ip := d.get("inprocess_zstd", {})) and "error" not in ip else "-"])
        parts.append("Phase M per-block compression (saving against the raw transaction blocks of that part of the ledger)\n"
                     "dict = raw-content dictionary of every certificate of that part (bytes / certificates); extents = zstd 3 per 128 KiB of the stored\n"
                     "records rounded to 4 KiB (transparent file-system compression without a dictionary); decompress = microseconds per block\n"
                     "without / with the dictionary: CLI = one zstd process over one file per block (an upper bound); in-process = libzstd through Node\n"
                     + table(["cond", "ledger part", "tx", "raw B/tx", "gzip6", "zstd3", "zstd3+dict", "trained", "extents",
                              "dict B/certs", "zstd3+dict B/tx", "decompress us (CLI)", "decompress us (in-process)"], t))

        t = []
        keys = ["copy compress=zstd:3", "copy compress-force=zstd:3", "append compress=zstd:3", "append compress-force=zstd:3"]
        for c in mconds:
            cs = compsize(os.path.join(out, "M", c, "btrfs.txt"))
            d1 = load(os.path.join(out, "M", c, "blockcomp_single.json")) or {}
            est = d1.get("extents_128k", {}).get("whole_files", {})
            g = lambda k: (f"{100 * cs[k]['disk'] / cs[k]['referenced']:.1f}%" if k in cs and cs[k]["referenced"] else "-")
            t.append([c] + [g(k) for k in keys] + [f"{100 * est['compressed_on_disk'] / est['bytes']:.1f}%" if est else "-",
                            str(cs[keys[0]]["referenced"]) if keys[0] in cs else "-"])
        parts.append("btrfs volume (whole block files of the phase M ledger: one-identity and many-identity parts together)\n"
                     "disk usage (compsize) as a percentage of the file size; copy = files copied whole, append = rewritten one block at a\n"
                     "time with fsync after each, as the peer writes them; estimate = 128 KiB-extent estimate of blockcomp.py\n"
                     + table(["cond", "copy compress", "copy force", "append compress", "append force", "estimate", "file bytes"], t))

        # TLS groups
        for c in mconds:
            d = load(os.path.join(out, "M", c, "kemprobe.json"))
            if not d:
                continue
            groups = d["groups"]
            t = [["client self-test"] + [("yes" if x["ok"] else "no") for x in (d.get("client_selftest") or [])]]
            for tg in d["targets"]:
                t.append([tg["name"]] + [("yes" if x["ok"] else "no") for x in tg["results"]])
            parts.append(f"TLS 1.3 key-exchange groups accepted (one group offered per handshake), network {c}; node {d['node']}, OpenSSL {d['openssl']}\n"
                         + table(["target"] + groups, t))
            break
        others = []
        first = None
        for c in mconds:
            d = load(os.path.join(out, "M", c, "kemprobe.json"))
            if not d:
                continue
            sig = [(tg["name"], [x["ok"] for x in tg["results"]]) for tg in d["targets"]]
            if first is None:
                first = sig
            elif sig != first:
                others.append(c)
        if first is not None:
            parts.append("key-exchange groups identical on every network: " + ("yes" if not others else "no, differs on " + ", ".join(others)))
        for c in mconds:
            p = os.path.join(out, "M", c, "kem_versions.txt")
            if os.path.exists(p):
                parts.append(f"node versions and chaincode link ({c})\n" + open(p).read().strip())
                break

        d = load(os.path.join(out, "M", "mldsa87", "negctl.json"))
        if d:
            t = [[r["test"], r["expected"], r["stage"] or "-", r.get("code_name") or "-", r.get("substitute_signature_bytes", "-"),
                  r.get("original_signature_bytes", "-"), "yes" if r.get("pass") else "NO"] for r in d["results"]]
            parts.append(f"Negative controls on the ML-DSA-87 network: {d['passed']}/{d['tests']} as expected\n"
                         + table(["test", "expected", "stage", "code", "substitute sig B", "original sig B", "as expected"], t))

    # ================================================================ phase W
    wrows = [r for r in rows if r["exp"] == "W"]
    if wrows:
        t = []
        for c in order({r["cond"] for r in wrows}):
            byrep = {}
            for r in wrows:
                if r["cond"] == c:
                    byrep.setdefault(r["rep"], {})[r["net"].split("_")[0] if not r["net"].endswith("unverified") else r["net"]] = r
            none = [num(v["none"]["tx_per_s"]) for v in byrep.values() if "none" in v]
            wan = [num(v["wan10"]["tx_per_s"]) for v in byrep.values() if "wan10" in v]
            ratios = [num(v["wan10"]["tx_per_s"]) / num(v["none"]["tx_per_s"]) for v in byrep.values() if "none" in v and "wan10" in v]
            p50n = [num(v["none"]["p50_ms"]) for v in byrep.values() if "none" in v]
            p50w = [num(v["wan10"]["p50_ms"]) for v in byrep.values() if "wan10" in v]
            t.append([c, len(byrep), fmt(*ci(none)[:2]), fmt(*ci(wan)[:2]), fmt(*ci(ratios)[:2], d=3), fmt(*ci(p50n)[:2], d=0), fmt(*ci(p50w)[:2], d=0)])
        parts.append("Phase W: 10 ms delay and 10 Mbit/s on every node's traffic to the other nodes, 20 clients\n"
                     + table(["cond", "reps", "tx/s none", "tx/s 10 Mbit/s", "ratio (paired)", "p50 ms none", "p50 ms 10 Mbit/s"], t))
        bad = [r for r in wrows if "unverified" in r["net"]]
        if bad:
            parts.append(f"WARNING: {len(bad)} phase W rows have unverified round trips")

    # ================================================================ phase L
    for c in order({os.path.basename(p) for p in glob.glob(os.path.join(out, "L", "*"))}):
        D = os.path.join(out, "L", c)
        lr = sorted([r for r in rows if r["exp"] == "L" and r["cond"] == c], key=lambda r: int(r["chunk"]))
        try:
            growth = {int(r["step"]): r for r in csv.DictReader(open(os.path.join(D, "ledger_growth.csv")))}
        except OSError:
            growth = {}
        try:
            mem = [{k: num(v) for k, v in r.items()} for r in csv.DictReader(open(os.path.join(D, "memio.csv")))]
        except OSError:
            mem = []
        t, xs, ys, rd = [], [], [], []
        for r in lr:
            k = int(r["chunk"])
            t0, t1 = num(r["start_unix"]), num(r["end_unix"])
            w = [m for m in mem if m["unix_time"] is not None and t0 - 6 <= m["unix_time"] <= t1 + 6]   # samples every 5 s
            g = growth.get(k)
            hw = (num(g["ledger_total"]) + num(g["peer2_ledger_total"]) + num(g["orderer_ledger_total"])) / 1e9 if g else None
            if len(w) >= 2:
                a, b = w[0], w[-1]
                n = num(r["n_tx"]) or 1
                dt = b["cpu_total_jiffies"] - a["cpu_total_jiffies"]
                io = 100 * (b["cpu_iowait_jiffies"] - a["cpu_iowait_jiffies"]) / dt if dt else None
                maj = 1000 * (b["pgmajfault"] - a["pgmajfault"]) / n
                rin = (b["pgpgin_kb"] - a["pgpgin_kb"]) / n
                wout = (b["pgpgout_kb"] - a["pgpgout_kb"]) / n
                swp = (b["pswpin"] - a["pswpin"]) + (b["pswpout"] - a["pswpout"])
                cached = statistics.fmean(m["cached_kb"] for m in w) / 1048576
                avail = min(m["mem_available_kb"] for m in w) / 1048576
                t.append([k, int(num(g["alerts"])) if g else "-", r["tx_per_s"], f"{hw:.2f}" if hw is not None else "-",
                          f"{cached:.2f}", f"{avail:.2f}", f"{maj:.1f}", f"{rin:.1f}", f"{wout:.1f}", f"{io:.1f}" if io is not None else "-", int(swp)])
                xs.append(k)
                ys.append(num(r["tx_per_s"]))
                rd.append(rin)
            else:
                t.append([k, int(num(g["alerts"])) if g else "-", r["tx_per_s"], f"{hw:.2f}" if hw is not None else "-"] + ["-"] * 7)
        if not t:
            continue
        mt = mem[0]["mem_total_kb"] / 1048576 if mem and mem[0]["mem_total_kb"] else None
        s = f"Phase L {c}: 50 clients, chunks of {lr[0]['n_tx'] if lr else '?'} alerts; host memory {mt:.2f} GiB\n" if mt else f"Phase L {c}\n"
        s += ("per chunk: host-wide ledger (both peers + orderer) after the chunk, mean page cache and lowest available memory\n"
              "during the chunk, major page faults per 1000 alerts, KiB read from and written to disk per alert (pgpgin/pgpgout),\n"
              "CPU time in I/O wait, pages swapped\n")
        s += table(["chunk", "alerts", "tx/s", "ledger GB", "cache GiB", "avail GiB", "majflt/1k", "read KiB/alert", "write KiB/alert", "iowait %", "swap pages"], t)
        f = ols([float(x) for x in range(1, len(lr) + 1)], [num(r["tx_per_s"]) for r in lr]) if len(lr) >= 3 else None
        if f:
            s += f"\ntrend of tx/s over chunks: {f['slope']:+.2f} tx/s per chunk (SE {f['se']:.2f}), p = {f['p']:.3g}, n = {f['n']}"
        pr = pearson(rd, ys) if len(rd) >= 3 else None
        if pr:
            s += f"\ncorrelation of tx/s with disk reads per alert: r = {pr[0]:+.2f}, p = {pr[1]:.3g}"
        parts.append(s)

    print("\n\n".join(parts) if parts else "no results")


if __name__ == "__main__":
    main(sys.argv[1])
SUMMARIZE2_PY_EOF_R2
cat > "$OUT/tools/append_sync.py" <<'APPEND_SYNC_PY_EOF_R2'
"""Rewrite Fabric block files the way the peer writes them: one block record at a time, appended to the
file and followed by fsync (Fabric's block file writer syncs after every block). On a file system with
transparent compression this shows the extents that the peer itself would produce.

Usage: python3 append_sync.py <destination directory> blockfile_000000 [more block files]
"""
import os
import sys


def varint(b, i):
    r = s = 0
    while True:
        c = b[i]
        r |= (c & 0x7F) << s
        i += 1
        if not c & 0x80:
            return r, i
        s += 7


def main(dst, files):
    n = 0
    for p in files:
        b = open(p, "rb").read()
        fd = os.open(os.path.join(dst, os.path.basename(p)), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)
        try:
            i = 0
            while i < len(b):
                ln, j = varint(b, i)
                os.write(fd, b[i:j + ln])
                os.fsync(fd)
                i = j + ln
                n += 1
        finally:
            os.close(fd)
        if os.path.getsize(os.path.join(dst, os.path.basename(p))) != len(b):
            raise SystemExit(f"size mismatch for {p}")
    print(f"appended {n} block records with fsync after each")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2:])
APPEND_SYNC_PY_EOF_R2
cp "$0" "$OUT/tools/revision2_run.sh" 2>/dev/null

echo "exp,cond,rep,net,pos,chunk,concurrency,n_tx,failed_workers,tx_per_s,mean_ms,p50_ms,p95_ms,p99_ms,wall_s,key_type,height_before,height_after,rtt_orderer_ms,rtt_peer_ms,rtt_chaincode_ms,n_identities,start_unix,end_unix" > "$CSV"

# ---------------------------------------------------------------- orderer batch settings (must be the paper's defaults)
batch_line_counts_ok() {
  [ "$(grep -cE '^ *BatchTimeout:' "$CFG")" = 1 ] && [ "$(grep -cE '^ *PreferredMaxBytes:' "$CFG")" = 1 ]
}
set_batch() {   # $1 = PreferredMaxBytes, $2 = BatchTimeout
  MODIFIED=1
  sed -i -E "s/^( *PreferredMaxBytes:).*/\1 $1/; s/^( *BatchTimeout:).*/\1 $2/" "$CFG"
  grep -qE "^ *PreferredMaxBytes: $1\$" "$CFG" && grep -qE "^ *BatchTimeout: $2\$" "$CFG"
}

# ---------------------------------------------------------------- one condition = CA key request + channel capability
CUR_ALGO=""; CUR_SIZE=""     # key request of the current condition (also used for the extra client identities)
configure() {   # $1 = cond
  local cond=$1 algo="" size="" cap=V3_0
  case $cond in
    ecdsa)    ;;
    mldsa44)  algo=mldsa;        size=44 ;;
    mldsa65)  algo=mldsa;        size=65 ;;
    mldsa87)  algo=mldsa;        size=87 ;;
    hybrid44) algo=mldsa-hybrid; size=44; cap=V3_0_HYBRID ;;
    *) log "unknown cond $cond"; return 1 ;;
  esac
  CUR_ALGO=$algo; CUR_SIZE=$size
  cd "$TN" || return 1
  MODIFIED=1
  git checkout -q -- organizations/fabric-ca/ || return 1
  if [ -n "$algo" ]; then
    for o in org1 org2 ordererOrg; do
      sed -i "/^csr:\$/a\\   keyrequest:\\n     algo: $algo\\n     size: $size" organizations/fabric-ca/$o/fabric-ca-server-config.yaml
    done
    sed -i "/fabric-ca-client enroll/{/enrollment.profile tls/!s/fabric-ca-client enroll /fabric-ca-client enroll --csr.keyrequest.algo $algo --csr.keyrequest.size $size /}" organizations/fabric-ca/registerEnroll.sh
    [ "$(grep -c "keyrequest.algo $algo --" organizations/fabric-ca/registerEnroll.sh)" = 11 ] || { log "configure $cond: registerEnroll edit count wrong"; return 1; }
    [ "$(grep -c "algo: $algo\$" organizations/fabric-ca/*/fabric-ca-server-config.yaml | awk -F: '{s+=$2} END{print s}')" = 3 ] || { log "configure $cond: CA config edit wrong"; return 1; }
  fi
  sed -i -E '/Channel: &ChannelCapabilities/,/Orderer: &OrdererCapabilities/ s/V3_0(_HYBRID)?: true/'"$cap"': true/' configtx/configtx.yaml
  grep -A12 "Channel: &ChannelCapabilities" configtx/configtx.yaml | grep -q "^ *$cap: true" || { log "configure $cond: capability $cap not set"; return 1; }
  return 0
}

restore_defaults() {
  cd "$TN" && git checkout -q -- organizations/fabric-ca/ \
    && sed -i -E '/Channel: &ChannelCapabilities/,/Orderer: &OrdererCapabilities/ s/V3_0(_HYBRID)?: true/V3_0: true/' configtx/configtx.yaml
}

net_down() {
  cd "$TN" && ./network.sh down > "$1" 2>&1
  docker rm -f peer0org1_cityanchor_ccaas peer0org2_cityanchor_ccaas >/dev/null 2>&1   # network.sh's kill misses them
  true
}

der() { openssl x509 -in "$1" -outform DER 2>/dev/null | wc -c; }
height() { timeout 60 peer channel getinfo -c mychannel 2>/dev/null | grep -o '"height": *"\?[0-9]*' | grep -o '[0-9]*$'; }
ip_of() { docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$1" 2>/dev/null; }

# ---------------------------------------------------------------- network up + chaincode + CLI invoke (common to every run)
bring_up() {   # $1 = cond, $2 = run directory, $3 = label ; leaves the shell in $TN with org1's peer CLI environment
  local cond=$1 D=$2 L=$3
  net_down "$D/down.log"
  configure "$cond" || return 1
  cd "$TN"
  if ! bgwait timeout 900 ./network.sh up createChannel -c mychannel -ca > "$D/up.log" 2>&1 || ! grep -q "Channel 'mychannel' joined" "$D/up.log"; then
    log "$L: network up FAILED (see $D/up.log)"; tail -5 "$D/up.log" >> "$LOG"; return 1; fi
  # the batch values written into the channel's genesis block (the paper's defaults: 512 KB, 2 s)
  local gb="" gt=""
  if FABRIC_CFG_PATH=$TN/configtx configtxgen -inspectBlock "$TN/channel-artifacts/mychannel.block" > "$D/genesis.json" 2> "$D/genesis.err" \
     && read -r gb gt < <(python3 -I -c 'import json, sys
v = json.load(open(sys.argv[1]))["data"]["data"][0]["payload"]["data"]["config"]["channel_group"]["groups"]["Orderer"]["values"]
print(v["BatchSize"]["value"]["preferred_max_bytes"], v["BatchTimeout"]["value"]["timeout"])' "$D/genesis.json" 2>> "$D/genesis.err") \
     && [ -n "$gt" ]; then
    echo "preferred_max_bytes=$gb timeout=$gt" > "$D/batch_in_force.txt"
    if [ "$gb" != 524288 ] || [ "$gt" != 2s ]; then log "$L: genesis block holds preferred_max_bytes=$gb timeout=$gt, expected 524288 2s - run discarded"; return 1; fi
  else
    log "$L: WARNING could not inspect the genesis block (see $D/genesis.err); continuing"; echo "not verified" > "$D/batch_in_force.txt"
  fi
  if ! bgwait timeout 900 ./network.sh deployCCAAS -ccn cityanchor -ccp ~/pqc/cityanchor/chaincode > "$D/deploy.log" 2>&1 \
       || ! grep -q "Docker container started succesfully" "$D/deploy.log"; then
    log "$L: deployCCAAS FAILED (see $D/deploy.log)"; tail -5 "$D/deploy.log" >> "$LOG"; return 1; fi
  local O1=$TN/organizations/peerOrganizations/org1.example.com
  { echo "user1_msp_der $(der $O1/users/User1@org1.example.com/msp/signcerts/cert.pem)"
    echo "peer0org1_msp_der $(der $O1/peers/peer0.org1.example.com/msp/signcerts/cert.pem)"
    echo "orderer_msp_der $(der $TN/organizations/ordererOrganizations/example.com/orderers/orderer.example.com/msp/signcerts/orderer.example.com-cert.pem)"
    echo "peer0org1_tls_der $(der $O1/peers/peer0.org1.example.com/tls/signcerts/cert.pem)"
    echo "user1_keystore_files $(ls $O1/users/User1@org1.example.com/msp/keystore | wc -l)"
    openssl x509 -in $O1/users/User1@org1.example.com/msp/signcerts/cert.pem -noout -text | grep -m2 "Public Key Algorithm\|Signature Algorithm"
  } > "$D/certs.txt" 2>&1
  # one AnchorAlert through the peer CLI (baseline protocol), after the chaincode servers have started
  local w try
  for w in $(seq 1 30); do
    docker logs peer0org1_cityanchor_ccaas 2>&1 | grep -q "Bootstrap process completed" \
      && docker logs peer0org2_cityanchor_ccaas 2>&1 | grep -q "Bootstrap process completed" && break
    sleep 2
  done
  sleep 5
  export FABRIC_CFG_PATH=$TN/../config/
  source ./scripts/envVar.sh > /dev/null; setGlobals 1 > /dev/null
  local hb; hb=$(height)
  for try in 1 2 3 4 5 6; do
    bgwait timeout 90 peer chaincode invoke -o localhost:7050 --ordererTLSHostnameOverride orderer.example.com --tls \
      --cafile "$TN/organizations/ordererOrganizations/example.com/tlsca/tlsca.example.com-cert.pem" -C mychannel -n cityanchor \
      --peerAddresses localhost:7051 --tlsRootCertFiles "$O1/peers/peer0.org1.example.com/tls/ca.crt" \
      --peerAddresses localhost:9051 --tlsRootCertFiles "$TN/organizations/peerOrganizations/org2.example.com/peers/peer0.org2.example.com/tls/ca.crt" \
      -c '{"function":"AnchorAlert","Args":["alert-1","Transport","dt8","abc123","1"]}' > "$D/invoke.log" 2>&1
    grep -q "status:200" "$D/invoke.log" && break
    cp "$D/invoke.log" "$D/invoke_try$try.log"; log "$L: invoke attempt $try failed ($(grep -o "connect: [a-z ]*\|status:[0-9]*" "$D/invoke.log" | tail -1)), retrying in 10 s"
    sleep 10
  done
  if ! grep -q "status:200" "$D/invoke.log"; then
    log "$L: smoke invoke FAILED after 6 attempts"; tail -1 "$D/invoke.log" | tail -c 600 >> "$LOG"
    for c in peer0.org1.example.com orderer.example.com; do echo "-- $c" >> "$D/container_tail.log"; docker logs --tail 40 $c >> "$D/container_tail.log" 2>&1; done
    return 1; fi
  [ "$try" -gt 1 ] && log "$L: invoke succeeded on attempt $try"
  if [ -n "$hb" ]; then   # the invoke returns once the orderer accepts it; wait until its block is on the peer
    for w in $(seq 1 30); do [ "$(height)" -gt "$hb" ] 2>/dev/null && break; sleep 1; done
    [ "$(height)" -gt "$hb" ] 2>/dev/null || log "$L: WARNING height did not rise after the CLI invoke"
  fi
  sleep 3
  return 0
}

# ---------------------------------------------------------------- one benchmark (appends one CSV row; returns 0 if it ran)
# $1 exp $2 cond $3 rep $4 net $5 pos $6 chunk $7 n $8 conc $9 json path ${10} rtt fields "a,b,c"
# env: BENCH_JS (default bench_night.mjs), IDS_DIR (for bench_multi.mjs), BENCH_TO (timeout in s)
bench() {
  local exp=$1 cond=$2 rep=$3 net=$4 pos=$5 chunk=$6 n=$7 conc=$8 J=$9 rtt=${10:-,,} h0 h1 to t0 t1 js=${BENCH_JS:-bench_night.mjs}
  to=${BENCH_TO:-$(( n / 20 + 300 ))}; [ "$to" -lt 600 ] && to=600
  h0=$(height); t0=$(date +%s)
  ( cd "$BENCH" && FABRIC_SAMPLES=~/pqc/fabric-samples OUT_JSON="$J" COND=$cond REP=$rep IDS_DIR="${IDS_DIR:-}" \
      exec timeout $to node "$js" $n $conc ) > "${J%.json}.log" 2>&1 &
  CHILD=$!; wait "$CHILD"; CHILD=""
  t1=$(date +%s)
  sleep 3                      # let the last block commit on the peer before reading the height
  h1=$(height)
  if [ -s "$J" ]; then
    local fw; fw=$(node -p "require('$J').failed_workers" 2>/dev/null)
    [ "$fw" = 0 ] || log "$exp $cond rep$rep $net: WARNING $fw of $conc client workers stopped early (see ${J%.json}.log)"
    node -e "const f=(x,d)=>Number(x).toFixed(d);const r=require('$J');const l=r.latency_ms||{};console.log(['$exp','$cond','$rep','$net','$pos','$chunk',r.concurrency,r.n_tx,r.failed_workers,f(r.tx_per_s,2),f(l.mean,1),f(l.p50,1),f(l.p95,1),f(l.p99,1),f(r.wall_s,2),r.key_type,'$h0','$h1','$rtt',r.n_identities||1,'$t0','$t1'].join(','))" >> "$CSV"
    return 0
  fi
  log "$exp $cond rep$rep $net: bench FAILED"; tail -3 "${J%.json}.log" >> "$LOG"; return 1
}

# ---------------------------------------------------------------- netem on the node containers (phase W)
NODES="peer0.org1.example.com peer0.org2.example.com orderer.example.com"
NETEM_MODE=""      # prio (node-to-node only) | all (whole interface) | "" (unavailable)
shaper() {   # $1 = container, $2 = shell script ; runs in a helper container that shares the node's network namespace
  timeout 60 docker run --rm --net "container:$1" --cap-add NET_ADMIN "$NETSHOOT" sh -c "$2"
}
shape_on() {   # $1 = run directory ; every node delays and rate-limits its traffic to the other nodes
  local n o ips dev script f
  for n in $NODES; do
    ips=""; for o in $NODES; do [ "$o" = "$n" ] || ips="$ips $(ip_of "$o")"; done
    ips=${ips# }
    case "$ips" in *.*.*.*" "*.*.*.*) ;; *) echo "== $n: could not read the IPs of the other nodes ($ips)" >> "$1/netem.txt"; return 1 ;; esac
    dev='$(ip -o route get '"${ips%% *}"' | sed -E "s/.* dev ([^ ]+).*/\1/" | head -1)'
    if [ "$NETEM_MODE" = prio ]; then
      f=""; for o in $ips; do f="$f && tc filter add dev \$D parent 1: protocol ip prio 1 u32 match ip dst $o/32 flowid 1:4"; done
      script="D=$dev; tc qdisc del dev \$D root 2>/dev/null; tc qdisc add dev \$D root handle 1: prio bands 4 priomap 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 && tc qdisc add dev \$D parent 1:4 handle 40: netem delay $W_DELAY rate $W_RATE limit 10000 $f && tc qdisc show dev \$D && tc filter show dev \$D"
    else
      script="D=$dev; tc qdisc del dev \$D root 2>/dev/null; tc qdisc add dev \$D root netem delay $W_DELAY rate $W_RATE limit 10000 && tc qdisc show dev \$D"
    fi
    echo "== $n (targets:$ips)" >> "$1/netem.txt"
    shaper "$n" "$script" >> "$1/netem.txt" 2>&1 || { log "netem on $n FAILED (see $1/netem.txt)"; return 1; }
  done
  return 0
}
shape_off() {
  local n rc=0
  for n in $NODES; do
    shaper "$n" 'for D in $(ls /sys/class/net | grep -v "^lo$"); do tc qdisc del dev $D root 2>/dev/null; done; true' >> "$1/netem.txt" 2>&1 || rc=1
  done
  return $rc
}
rtt() {   # $1 = from container, $2 = to IP ; average round trip in ms ("" when ping fails)
  [ -n "$2" ] || return 0
  timeout 60 docker run --rm --net "container:$1" "$NETSHOOT" ping -c 5 -i 0.2 -q "$2" 2>/dev/null \
    | awk '/min\/avg/ { split($0, a, "= "); split(a[2], v, "/"); print v[2] }'
}

# ---------------------------------------------------------------- phase M helpers
enroll_ids() {   # $1 = run directory ; NID client identities of org1 with the condition's key type -> $1/ids/cuserK/msp
  local D=$1 i kf="" O1=$TN/organizations/peerOrganizations/org1.example.com CAF=$TN/organizations/fabric-ca/org1/ca-cert.pem
  [ -n "$CUR_ALGO" ] && kf="--csr.keyrequest.algo $CUR_ALGO --csr.keyrequest.size $CUR_SIZE"
  mkdir -p "$D/ids" "$D/cahome"
  for i in $(seq 1 "$NID"); do
    FABRIC_CA_CLIENT_HOME=$O1 timeout 60 fabric-ca-client register --caname ca-org1 --id.name "cuser$i" --id.secret "cuser${i}pw" \
      --id.type client --tls.certfiles "$CAF" >> "$D/enroll.log" 2>&1 || { log "register cuser$i FAILED (see $D/enroll.log)"; return 1; }
    # a separate client home for the new identities, so that org1's registrar (admin) configuration is never touched
    FABRIC_CA_CLIENT_HOME=$D/cahome timeout 60 fabric-ca-client enroll -u "https://cuser$i:cuser${i}pw@localhost:7054" --caname ca-org1 $kf \
      -M "$D/ids/cuser$i/msp" --tls.certfiles "$CAF" >> "$D/enroll.log" 2>&1 || { log "enroll cuser$i FAILED (see $D/enroll.log)"; return 1; }
  done
  local nc; nc=$(ls "$D"/ids/cuser*/msp/signcerts/*.pem 2>/dev/null | wc -l)
  [ "$nc" = "$NID" ] || { log "expected $NID client certificates, found $nc"; return 1; }
  # every new identity must have the key type of User1 (the condition's)
  local a1 ak
  a1=$(openssl x509 -in "$O1/users/User1@org1.example.com/msp/signcerts/cert.pem" -noout -text 2>/dev/null | grep -m1 "Public Key Algorithm")
  ak=$(openssl x509 -in "$(ls "$D"/ids/cuser1/msp/signcerts/*.pem | head -1)" -noout -text 2>/dev/null | grep -m1 "Public Key Algorithm")
  { echo "user1: $a1"; echo "cuser1: $ak"; echo "cuser1 der bytes: $(der "$(ls "$D"/ids/cuser1/msp/signcerts/*.pem | head -1)")"
    echo "keystore files of cuser1: $(ls "$D"/ids/cuser1/msp/keystore | wc -l)"; } > "$D/ids_keytype.txt"
  [ "$a1" = "$ak" ] || { log "key type of the new identities ($ak) differs from User1 ($a1)"; return 1; }
  return 0
}
# The block files go onto a fresh loop-mounted btrfs volume twice per mount option: copied whole ("copy",
# the best case) and rewritten one block at a time with fsync after each, as the peer writes them ("append").
btrfs_measure() {   # $1 = directory with the block files, $2 = output file
  local src=$1 o=$2 mb
  mb=$(( $(du -sm "$src" | cut -f1) * 3 + 400 ))
  timeout 2400 docker run --rm --privileged -v "$src":/src:ro -v "$OUT/tools":/tools:ro "$BTRFS_IMG" sh -c '
    set -e
    for how in copy append; do
      for opt in compress=zstd:3 compress-force=zstd:3; do
        truncate -s '"$mb"'M /tmp/vol.img; mkfs.btrfs -q -f /tmp/vol.img; mkdir -p /mnt/b
        mount -o loop,$opt /tmp/vol.img /mnt/b
        if [ $how = copy ]; then cp /src/blockfile_* /mnt/b/; else python3 /tools/append_sync.py /mnt/b /src/blockfile_*; fi
        sync
        echo "== $how $opt"; ls -l /mnt/b; compsize -b /mnt/b
        umount /mnt/b; rm -f /tmp/vol.img
      done
    done' > "$o" 2>&1
}
kem_probe() {   # $1 = run directory
  local D=$1 f
  { echo "== versions"; docker exec peer0.org1.example.com peer version 2>&1; docker exec orderer.example.com orderer version 2>&1
    docker exec ca_org1 fabric-ca-server version 2>&1
    echo "== chaincode container (deployCCAAS) environment"; docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' peer0org1_cityanchor_ccaas 2>&1 | grep -i "CHAINCODE\|TLS"
    echo "== chaincode package connection.json"
    for f in "$TN"/cityanchor*.tar.gz "$TN"/*/cityanchor*.tar.gz; do [ -f "$f" ] && { echo "-- $f"; tar -xzOf "$f" code.tar.gz 2>/dev/null | tar -xzO connection.json 2>/dev/null; echo; }; done
    echo "== deploy log, TLS lines"; grep -i "tls" "$D/deploy.log" | head -20
    if [ -n "$NETSHOOT_OK" ]; then
      echo "== TLS ClientHello from peer0.org1's network namespace to its chaincode server (expected to fail if the link is plaintext)"
      timeout 60 docker run --rm --net container:peer0.org1.example.com "$NETSHOOT" sh -c 'echo | timeout 8 openssl s_client -connect peer0org1_cityanchor_ccaas:9999 -brief 2>&1 | head -8'
      echo "== plain TCP connect to the chaincode server"
      timeout 60 docker run --rm --net container:peer0.org1.example.com "$NETSHOOT" sh -c 'nc -z -w 5 peer0org1_cityanchor_ccaas 9999 && echo "tcp 9999 open"'
    fi; } > "$D/kem_versions.txt" 2>&1
  ( exec timeout 600 env OUT_JSON="$D/kemprobe.json" SELF_CERT="$OUT/tools/self.crt" SELF_KEY="$OUT/tools/self.key" node "$OUT/tools/kemprobe.mjs" \
      peer0org1=localhost:7051:peer0.org1.example.com peer0org2=localhost:9051:peer0.org2.example.com \
      orderer=localhost:7050:orderer.example.com orderer_admin=localhost:7053:orderer.example.com ca_org1=localhost:7054:localhost ) > "$D/kemprobe.log" 2>&1 &
  CHILD=$!; wait "$CHILD"; CHILD=""
  if [ -s "$D/kemprobe.json" ]; then log "K $(grep -v '^{\|^ \|^}' "$D/kemprobe.log" | tr '\n' ';' | head -c 1500)"
  else log "K kemprobe FAILED (see $D/kemprobe.log)"; fi
}

# ---------------------------------------------------------------- phase M
run_M() {   # $1 = cond
  local cond=$1 D=$OUT/M/$1 t0=$(date +%s) L="M $1" hS hM
  mkdir -p "$D"
  bring_up "$cond" "$D" "$L" || return 1
  local TNO=$TN/organizations O1=$TN/organizations/peerOrganizations/org1.example.com O2=$TN/organizations/peerOrganizations/org2.example.com
  # M1: one client identity (the paper's client)
  if BENCH_JS=bench_night.mjs bench M1 "$cond" 1 none 1 "" "$M_N" "$M_CONC" "$D/bench_single.json"; then log "$L one identity: $(tail -1 "$CSV" | cut -d, -f8-11,14)"
  else return 1; fi
  hS=$(height)
  # M2: NID client identities in round robin
  local te=$(date +%s)
  enroll_ids "$D" || return 1
  log "$L: $NID client identities enrolled in $(( $(date +%s) - te )) s ($(sed -n 2p "$D/ids_keytype.txt" | sed 's/^ *//'))"
  if BENCH_JS=bench_multi.mjs IDS_DIR="$D/ids" bench M2 "$cond" 1 none 2 "" "$M_N" "$M_CONC" "$D/bench_multi.json"; then
    log "$L $NID identities: $(tail -1 "$CSV" | cut -d, -f8-11,14) | identities used $(node -p "const r=require('$D/bench_multi.json');r.identities_used+' of '+r.n_identities+', '+r.tx_per_identity_min+'-'+r.tx_per_identity_max+' tx each'")"
  else return 1; fi
  hM=$(height)
  echo "height_after_single=$hS height_after_multi=$hM" > "$D/heights.txt"
  docker exec peer0.org1.example.com sh -c 'cd /var/hyperledger/production/ledgersData && for p in * chains/* chains/chains/*; do du -sb "$p"; done 2>/dev/null' > "$D/ledger_du.txt" 2>&1
  mkdir -p "$D/raw" "$D/certs_nodes" "$D/certs_user1" "$D/certs_multi"
  cp "$O1/users/User1@org1.example.com/msp/signcerts/cert.pem" "$D/certs_user1/user1.pem"
  cp "$O1/peers/peer0.org1.example.com/msp/signcerts/cert.pem" "$D/certs_nodes/peer0org1.pem"
  cp "$O2/peers/peer0.org2.example.com/msp/signcerts/cert.pem" "$D/certs_nodes/peer0org2.pem"
  cp "$TNO/ordererOrganizations/example.com/orderers/orderer.example.com/msp/signcerts/orderer.example.com-cert.pem" "$D/certs_nodes/orderer.pem"
  local i; for i in $(seq 1 "$NID"); do cp "$(ls "$D"/ids/cuser$i/msp/signcerts/*.pem | head -1)" "$D/certs_multi/cuser$i.pem"; done
  local f files=()
  for f in $(docker exec peer0.org1.example.com ls /var/hyperledger/production/ledgersData/chains/chains/mychannel | grep '^blockfile_' | sort); do
    docker cp peer0.org1.example.com:/var/hyperledger/production/ledgersData/chains/chains/mychannel/$f "$D/raw/$f" > /dev/null 2>&1 && files+=("$D/raw/$f")
  done
  if [ ${#files[@]} -gt 0 ] && [ -n "$hS" ]; then
    # one identity: blocks 0 .. hS-1 (as Table 10 of the first revision); many identities: blocks hS ..
    if bgwait python3 -I "$OUT/tools/blockcomp.py" "${files[@]}" --max-block $(( hS - 1 )) --json "$D/blockcomp_single.json" \
         --certs "$D"/certs_nodes/*.pem "$D"/certs_user1/*.pem > "$D/blockcomp_single.txt" 2>&1 \
       && bgwait python3 -I "$OUT/tools/blockcomp.py" "${files[@]}" --min-block "$hS" --json "$D/blockcomp_multi.json" \
         --certs "$D"/certs_nodes/*.pem "$D"/certs_multi/*.pem > "$D/blockcomp_multi.txt" 2>&1; then
      log "$L: compression $(python3 -I -c 'import json, sys
for lab, p in (("one identity", sys.argv[1]), ("many identities", sys.argv[2])):
    d = json.load(open(p)); b = d["per_block"]
    print("%s: raw/tx %s, zstd3 -%s%%, zstd3+certs -%s%%, trained -%s%%, 128KiB extents -%s%%, cert dictionary %s B, cert occurrences %s |" % (
        lab, d["raw_bytes_per_tx"], b["zstd3"]["saving_pct"], b["zstd3_certs"]["saving_pct"], d["trained_dictionary"].get("zstd3_trained_saving_pct"),
        d["extents_128k"]["transaction_records"]["saving_pct"], d["cert_dictionary_bytes"], d["certificates_summary"]["occurrences_total"]), end=" ")' \
        "$D/blockcomp_single.json" "$D/blockcomp_multi.json" 2>&1)"
    else log "$L: blockcomp FAILED (see $D/blockcomp_*.txt)"; fi
    if [ -n "$BTRFS_OK" ]; then
      if btrfs_measure "$D/raw" "$D/btrfs.txt"; then log "$L: btrfs $(grep '^== \|^TOTAL' "$D/btrfs.txt" | tr -s ' ' | tr '\n' ' ')"
      else log "$L: btrfs measurement FAILED (see $D/btrfs.txt)"; fi
    fi
  else log "$L: no block files copied or no height"; fi
  # K: TLS key-exchange groups of the nodes
  kem_probe "$D"
  # T5 under ML-DSA-87
  if [ "$cond" = mldsa87 ]; then
    ( cd "$BENCH" && FABRIC_SAMPLES=~/pqc/fabric-samples COND=$cond OUT_JSON="$D/negctl.json" exec timeout 900 node negctl.mjs ) > "$D/negctl.log" 2>&1 &
    CHILD=$!; wait "$CHILD"; CHILD=""
    if [ -s "$D/negctl.json" ]; then
      log "$L: negative controls $(node -e "const r=require('$D/negctl.json');console.log(r.passed+'/'+r.tests+' as expected | '+r.results.map(x=>x.test+':'+(x.stage==='commit'?x.code_name:x.stage)+(x.substitute_signature_bytes?'('+x.substitute_signature_bytes+' B for '+x.original_signature_bytes+' B)':'')+(x.pass?'':'(UNEXPECTED)')).join(' '))")"
    else log "$L: negctl FAILED (see $D/negctl.log)"; tail -5 "$D/negctl.log" >> "$LOG"; fi
  fi
  rm -rf "$D/ids"/*/msp/keystore      # private keys of throw-away identities are not kept in the results
  log "$L: done in $(( $(date +%s) - t0 )) s"
  return 0
}

# ---------------------------------------------------------------- phase W: 10 Mbit/s links
run_W() {   # $1 = cond, $2 = rep
  local cond=$1 rep=$2 D=$OUT/W/$1/rep$2 L="W $1 rep$2" net pos=0 ok=0 io ip2 icc ro rp rc t0=$(date +%s)
  mkdir -p "$D"
  bring_up "$cond" "$D" "$L" || return 1
  io=$(ip_of orderer.example.com); ip2=$(ip_of peer0.org2.example.com); icc=$(ip_of peer0org1_cityanchor_ccaas)
  for net in $(printf 'none\nwan10\n' | shuf); do
    pos=$((pos+1))
    if [ "$net" = wan10 ]; then shape_on "$D" || { shape_off "$D"; log "$L: netem could not be applied; run discarded"; return 1; }
    else shape_off "$D" || log "$L: WARNING removing netem returned an error (see $D/netem.txt)"; fi
    ro=$(rtt peer0.org1.example.com "$io"); rp=$(rtt peer0.org1.example.com "$ip2"); rc=$(rtt peer0.org1.example.com "$icc")
    echo "$net pos$pos rtt peer0.org1->orderer=$ro peer0.org1->peer0.org2=$rp peer0.org1->chaincode=$rc" >> "$D/rtt.txt"
    local label=$net
    if [ "$net" = wan10 ]; then
      [ "$NETEM_MODE" = all ] && label=wan10_all
      awk -v r="$ro" -v p="$rp" 'BEGIN{exit !(r>=15 && r<=40 && p>=15 && p<=40)}' || { log "$L: WARNING round trips with netem are orderer $ro ms, peer $rp ms (expected about 20)"; label=${label}_unverified; }
    else
      awk -v r="$ro" 'BEGIN{exit !(r!="" && r<5)}' || { log "$L: WARNING round trip without netem is $ro ms"; label=none_unverified; }
    fi
    if BENCH_TO=$(( W_N / 4 + 300 )) bench W "$cond" "$rep" "$label" "$pos" "" "$W_N" "$W_CONC" "$D/bench_${net}.json" "$ro,$rp,$rc"; then
      ok=$((ok+1)); log "$L $label: $(tail -1 "$CSV" | cut -d, -f8-11,14) | rtt orderer $ro ms, peer $rp ms, chaincode $rc ms"
    fi
    sleep 5
  done
  shape_off "$D"
  log "$L: done in $(( $(date +%s) - t0 )) s ($ok/2 benchmarks)"
  [ $ok -gt 0 ]
}

# ---------------------------------------------------------------- phase L: long runs with memory / I/O logging
sampler() {   # $1 = csv ; one line every 5 s until killed
  echo "unix_time,mem_total_kb,mem_available_kb,cached_kb,dirty_kb,swap_free_kb,pgmajfault,pgpgin_kb,pgpgout_kb,pswpin,pswpout,cpu_total_jiffies,cpu_iowait_jiffies" > "$1"
  while true; do
    echo "$(date +%s),$(awk '/^MemTotal:/{a=$2} /^MemAvailable:/{b=$2} /^Cached:/{c=$2} /^Dirty:/{d=$2} /^SwapFree:/{e=$2} END{printf "%s,%s,%s,%s,%s",a,b,c,d,e}' /proc/meminfo),$(awk '{v[$1]=$2} END{printf "%s,%s,%s,%s,%s",v["pgmajfault"],v["pgpgin"],v["pgpgout"],v["pswpin"],v["pswpout"]}' /proc/vmstat),$(awk '$1=="cpu"{t=0; for(i=2;i<=NF;i++) t+=$i; printf "%s,%s", t, $6}' /proc/stat)" >> "$1"
    sleep 5
  done
}
snapshot() {   # $1 = run directory, $2 = step, $3 = alerts so far
  local D=$1 s=$2 a=$3 h t p2 od
  h=$(height)
  # one du per path: a single du with overlapping arguments skips directories it has already counted
  t=$(docker exec peer0.org1.example.com sh -c 'cd /var/hyperledger/production/ledgersData && for p in * chains/* chains/chains/*; do du -sb "$p"; done 2>/dev/null' 2>/dev/null)
  echo "$t" | grep -q "chains/chains/mychannel" || log "$D: WARNING ledger sizes could not be read at step $s"
  echo "== step $s alerts $a height $h $(date +%s)" >> "$D/ledger_du_all.txt"; echo "$t" >> "$D/ledger_du_all.txt"
  p2=$(docker exec peer0.org2.example.com du -sb /var/hyperledger/production/ledgersData 2>/dev/null | awk '{print $1}')
  od=$(docker exec orderer.example.com du -sb /var/hyperledger/production/orderer 2>/dev/null | awk '{print $1}')
  { echo "== step $s $(date +%s)"; timeout 60 docker stats --no-stream --format '{{.Name}},{{.CPUPerc}},{{.MemUsage}},{{.BlockIO}}' 2>&1; } >> "$D/docker_stats.txt"
  echo "$t" | awk -v s="$s" -v a="$a" -v h="$h" -v p2="$p2" -v od="$od" -v ts="$(date +%s)" '
    { sz[$2] = $1 }
    END {
      tot = 0; for (k in sz) if (k !~ /\//) tot += sz[k]
      bf = sz["chains/chains/mychannel"] + 0; idx = sz["chains/index"] + 0
      st = sz["stateLeveldb"] + 0; hi = sz["historyLeveldb"] + 0
      printf "%s,%s,%s,%.0f,%.0f,%.0f,%.0f,%.0f,%.0f,%s,%s,%s\n", s, a, h, tot, bf, idx, st, hi, tot - bf - idx - st - hi, p2, od, ts
    }' >> "$D/ledger_growth.csv"
}
run_L() {   # $1 = cond, $2 = alerts
  local cond=$1 total=$2 D=$OUT/L/$1 t0=$(date +%s) L="L $1" k nchunks alerts=1 ok=0 tc
  mkdir -p "$D"
  nchunks=$(( total / L_CHUNK ))
  bring_up "$cond" "$D" "$L" || { PH_PLAN[L]=$(( PH_PLAN[L] - nchunks )); return 1; }
  echo "step,alerts,height,ledger_total,block_files,block_index,state_db,history_db,other,peer2_ledger_total,orderer_ledger_total,unix_time" > "$D/ledger_growth.csv"
  sampler "$D/memio.csv" & SAMPLER=$!
  snapshot "$D" 0 "$alerts"
  for k in $(seq 1 "$nchunks"); do
    if stop_now; then PH_PLAN[L]=$(( PH_PLAN[L] - (nchunks - k + 1) )); break; fi
    tc=$(date +%s)
    if bench L "$cond" 1 none "$k" "$k" "$L_CHUNK" "$L_CONC" "$D/bench_chunk$k.json"; then
      alerts=$(( alerts + $(node -p "require('$D/bench_chunk$k.json').n_tx" 2>/dev/null || echo 0) )); ok=$((ok+1))
      sleep 5; snapshot "$D" "$k" "$alerts"
      log "$L chunk $k/$nchunks: $(tail -1 "$CSV" | cut -d, -f8-11) | alerts $alerts | host-wide ledger $(tail -1 "$D/ledger_growth.csv" | awk -F, '{printf "%.2f GB", ($4+$10+$11)/1e9}') | page cache $(tail -1 "$D/memio.csv" | awk -F, '{printf "%.2f GB, available %.2f GB", $4/1048576, $3/1048576}')"
      PH_DONE[L]=$(( PH_DONE[L] + 1 )); PH_SECS[L]=$(( PH_SECS[L] + $(date +%s) - tc ))
      progress "L $cond chunk $k/$nchunks done"
    else
      log "$L chunk $k: bench failed; stopping this condition"; PH_PLAN[L]=$(( PH_PLAN[L] - (nchunks - k + 1) )); break
    fi
  done
  kill "$SAMPLER" 2>/dev/null; wait "$SAMPLER" 2>/dev/null; SAMPLER=""
  log "$L: done in $(( $(date +%s) - t0 )) s ($ok/$nchunks chunks)"
  [ $ok -gt 0 ]
}

# ================================================================ preflight
log "revision2 run ($MODE) start; out=$OUT; hours=$HOURS"
log "plan: M conds='$M_CONDS' n=$M_N identities=$NID | W conds='$W_CONDS' reps=$W_REPS n=$W_N delay=$W_DELAY rate=$W_RATE | L '$L_PLAN' chunk=$L_CHUNK | DL=${DL:-none}"
PRE_FAIL=0; PRE_WARN=0
pre_ok()   { log "check OK    $*"; }
pre_warn() { log "check WARN  $*"; PRE_WARN=$((PRE_WARN+1)); }
pre_fail() { log "check FAIL  $*"; PRE_FAIL=$((PRE_FAIL+1)); }
for b in peer configtxgen fabric-ca-client node python3 openssl docker git shuf awk sha256sum zstd timeout; do
  command -v $b >/dev/null && pre_ok "$b on PATH" || pre_fail "$b not on PATH"; done
[ -f "$BENCH/node_modules/@hyperledger/fabric-gateway/package.json" ] && pre_ok "fabric-gateway $(node -p "require('$BENCH/node_modules/@hyperledger/fabric-gateway/package.json').version" 2>/dev/null) installed in $BENCH" || pre_fail "fabric-gateway not installed in $BENCH"
[ "$(sha256sum "$OUT/tools/bench_night.mjs" | cut -d' ' -f1)" = "$BENCH_SHA" ] && pre_ok "embedded benchmark client is the one of the paper's runs (sha256 ${BENCH_SHA:0:12})" || pre_fail "embedded benchmark client differs from the paper's (sha256)"
if [ -f "$BENCH/bench_night.mjs" ] && [ "$(sha256sum "$BENCH/bench_night.mjs" | cut -d' ' -f1)" != "$BENCH_SHA" ]; then
  pre_warn "$BENCH/bench_night.mjs differs from the paper's client; the run replaces it (a copy is kept as bench_night.mjs.before_revision2)"; fi
if [ "$MODE" != check ]; then
  [ -f "$BENCH/bench_night.mjs" ] && ! cmp -s "$BENCH/bench_night.mjs" "$OUT/tools/bench_night.mjs" && cp "$BENCH/bench_night.mjs" "$BENCH/bench_night.mjs.before_revision2"
  { cp "$OUT/tools/bench_night.mjs" "$BENCH/bench_night.mjs" && cp "$OUT/tools/bench_multi.mjs" "$BENCH/bench_multi.mjs" \
    && cp "$OUT/tools/negctl.mjs" "$BENCH/negctl.mjs"; } || pre_fail "could not write the client files into $BENCH"
fi
node -e "require('crypto').generateKeyPairSync('ml-dsa-87')" 2>/dev/null && pre_ok "Node $(node -v) supports ML-DSA" || pre_fail "Node $(node -v) has no ML-DSA"
node --check "$OUT/tools/bench_multi.mjs" 2>/dev/null && node --check "$OUT/tools/kemprobe.mjs" 2>/dev/null && pre_ok "client tools parse" || pre_fail "bench_multi.mjs or kemprobe.mjs does not parse"
# the self-test imports fabric-gateway from $BENCH/node_modules, so it must run from a file inside $BENCH
cp "$OUT/tools/negctl.mjs" "$BENCH/.negctl_selftest.mjs" 2>/dev/null
st=$(cd "$BENCH" && NEGCTL_SELFTEST=1 timeout 300 node .negctl_selftest.mjs 2>&1 | tail -1); rm -f "$BENCH/.negctl_selftest.mjs"
[ "$st" = "SELFTEST OK" ] && pre_ok "negative-control tool self-test (T5 under ML-DSA-87 included)" || pre_fail "negative-control tool self-test: $st"
python3 -I -c 'import ast,sys; [ast.parse(open(f).read()) for f in sys.argv[1:]]' "$OUT"/tools/*.py && pre_ok "python tools parse" || pre_fail "python tools do not parse"
# a throw-away certificate for the key-exchange probe's local self-test
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$OUT/tools/self.key" -subj /CN=localhost -days 2 -out "$OUT/tools/self.crt" > /dev/null 2>&1
if [ -s "$OUT/tools/self.crt" ]; then
  kp=$(SELF_CERT="$OUT/tools/self.crt" SELF_KEY="$OUT/tools/self.key" timeout 120 node "$OUT/tools/kemprobe.mjs" 2>&1 >/dev/null | grep "self-test")
  case "$kp" in *MLKEM1024=yes*) pre_ok "key-exchange probe: $kp" ;; *) pre_warn "key-exchange probe self-test: ${kp:-no output} (the client may not offer ML-KEM-1024; node results still recorded)" ;; esac
else pre_warn "could not make the probe's self-test certificate"; fi
[ -d "$TN" ] && cd "$TN" && pre_ok "test network at $TN" || pre_fail "no test network at $TN"
grep -q 'fabric-ca-client enroll' "$TN/organizations/fabric-ca/registerEnroll.sh" 2>/dev/null && grep -q -- '--id.type client' "$TN/organizations/fabric-ca/registerEnroll.sh" && pre_ok "registerEnroll.sh registers client identities (the extra identities use the same commands)" || pre_fail "registerEnroll.sh not as expected"
if batch_line_counts_ok; then
  if grep -qE '^ *BatchTimeout: 2s$' "$CFG" && grep -qE '^ *PreferredMaxBytes: 512 KB$' "$CFG"; then pre_ok "orderer defaults in configtx.yaml (BatchTimeout 2s, PreferredMaxBytes 512 KB)"
  elif [ "$MODE" != check ] && grep -qE '^ *BatchTimeout: (2s|500ms)$' "$CFG" && grep -qE '^ *PreferredMaxBytes: (512 KB|1 MB)$' "$CFG"; then
    if set_batch "512 KB" "2s"; then MODIFIED=0; pre_warn "restored BatchTimeout 2s and PreferredMaxBytes 512 KB left by an interrupted run"; else pre_fail "could not restore BatchTimeout 2s and PreferredMaxBytes 512 KB in $CFG"; fi
  else pre_fail "configtx.yaml does not hold BatchTimeout 2s and PreferredMaxBytes 512 KB"; grep -E '^ *(BatchTimeout|MaxMessageCount|PreferredMaxBytes):' "$CFG" >> "$LOG"; fi
else pre_fail "expected exactly one BatchTimeout and one PreferredMaxBytes line in $CFG"; fi
grep -qE '^ *MaxMessageCount: 10$' "$CFG" && pre_ok "MaxMessageCount 10" || pre_fail "MaxMessageCount is not 10 in $CFG"
if git -C "$TN" diff --quiet -- organizations/fabric-ca/ && grep -A12 "Channel: &ChannelCapabilities" "$CFG" | grep -q "^ *V3_0: true"; then pre_ok "CA files and channel capability at their defaults"
else pre_warn "CA files or channel capability not at their defaults (left by an interrupted run); every run restores them"; fi
others=$(docker ps -a --format '{{.Names}} {{.Label "com.docker.compose.project"}}' 2>/dev/null | awk '$1 ~ /^(peer0\.org[12]|orderer)\.example\.com$/ && $2 != "pqcnet" {print $1}' | xargs)
[ -z "$others" ] && pre_ok "no other Fabric network holds the container names" || pre_fail "containers of another compose project use the names: $others (stop that network first)"
# disk: ECDSA to 600,000 alerts writes about 10.6 GB host-wide (1.77 GB per 100,000 in the first revision)
free=$(df --output=avail -B1 ~ | tail -1)
case " $L_PLAN " in *" ecdsa:"*)
  need=$(printf '%s\n' $L_PLAN | awk -F: '$1=="ecdsa"{print int($2*17700/1e9)+6}')
  if [ "$free" -lt $(( need * 1000000000 )) ] 2>/dev/null && [ "$MODE" = full ]; then
    if [ "$free" -gt 12000000000 ]; then
      L_PLAN=$(printf '%s\n' $L_PLAN | awk -F: '$1=="ecdsa"{print "ecdsa:300000"; next} {print}' | xargs)
      pre_warn "free disk $(( free / 1000000000 )) GB < $need GB: the ECDSA long run is shortened to 300,000 alerts (host-wide ledger about 5.3 GB, the size at which ML-DSA-44 slowed); plan now '$L_PLAN'"
    else pre_fail "free disk $(( free / 1000000000 )) GB; at least 12 GB needed"; fi
  else pre_ok "free disk $(( free / 1000000000 )) GB"; fi ;;
*) [ "$free" -gt 12000000000 ] 2>/dev/null && pre_ok "free disk $(( free / 1000000000 )) GB" || pre_fail "less than 12 GB free in ~" ;;
esac
NETSHOOT_OK=""
if docker image inspect "$NETSHOOT" > /dev/null 2>&1 || timeout 600 docker pull -q "$NETSHOOT" > /dev/null 2>&1; then NETSHOOT_OK=1
elif timeout 600 docker pull -q nicolaka/netshoot:latest > /dev/null 2>&1; then NETSHOOT=nicolaka/netshoot:latest; NETSHOOT_OK=1; fi
if [ -n "$NETSHOOT_OK" ]; then
  pre_ok "helper image $NETSHOOT ($(docker image inspect -f '{{.Id}}' "$NETSHOOT" 2>/dev/null | cut -c8-19))"
  for t in tc ping; do timeout 120 docker run --rm "$NETSHOOT" sh -c "command -v $t" > /dev/null 2>&1 || { pre_warn "$t missing in $NETSHOOT"; NETSHOOT_OK=""; }; done
else pre_warn "helper image $NETSHOOT could not be pulled: phase W will be skipped"; fi
if [ -n "$NETSHOOT_OK" ]; then
  if timeout 120 docker run --rm --cap-add NET_ADMIN "$NETSHOOT" sh -c "tc qdisc add dev eth0 root handle 1: prio bands 4 priomap 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 && tc qdisc add dev eth0 parent 1:4 handle 40: netem delay $W_DELAY rate $W_RATE limit 10000 && tc filter add dev eth0 parent 1: protocol ip prio 1 u32 match ip dst 192.0.2.1/32 flowid 1:4" > "$OUT/netem_check.txt" 2>&1; then
    NETEM_MODE=prio; pre_ok "netem with prio and u32 filters (node-to-node traffic only)"
  elif timeout 120 docker run --rm --cap-add NET_ADMIN "$NETSHOOT" sh -c "tc qdisc add dev eth0 root netem delay $W_DELAY rate $W_RATE limit 10000" >> "$OUT/netem_check.txt" 2>&1; then
    NETEM_MODE=all; pre_warn "netem works but prio/u32 do not: the delay will apply to all traffic of the nodes, including chaincode (run 'sudo modprobe sch_prio cls_u32' once to fix)"
  else
    pre_warn "netem is not available in this kernel: phase W will be skipped (run 'sudo modprobe sch_netem sch_prio cls_u32' once, then start again)"; cat "$OUT/netem_check.txt" >> "$LOG"
  fi
fi
# btrfs helper: Ubuntu 24.04 with btrfs-progs and compsize; a loop-mounted volume inside a privileged container
BTRFS_OK=""
if ! docker image inspect "$BTRFS_IMG" > /dev/null 2>&1; then
  printf 'FROM ubuntu:24.04\nRUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends btrfs-progs btrfs-compsize python3-minimal && rm -rf /var/lib/apt/lists/*\n' \
    | timeout 900 docker build -q -t "$BTRFS_IMG" - > "$OUT/btrfs_build.txt" 2>&1 || true
fi
if docker image inspect "$BTRFS_IMG" > /dev/null 2>&1; then
  if timeout 300 docker run --rm --privileged "$BTRFS_IMG" sh -c 'set -e; truncate -s 300M /tmp/v.img; mkfs.btrfs -q -f /tmp/v.img; mkdir -p /mnt/b; mount -o loop,compress=zstd:3 /tmp/v.img /mnt/b; head -c 4000000 /dev/zero > /mnt/b/z; sync; compsize -b /mnt/b; umount /mnt/b; python3 -c "print(1)"' > "$OUT/btrfs_check.txt" 2>&1 \
     && grep -q "^zstd" "$OUT/btrfs_check.txt"; then
    BTRFS_OK=1; pre_ok "btrfs with compress=zstd:3 can be mounted in a privileged container ($(uname -r))"
  else pre_warn "btrfs cannot be mounted here (see btrfs_check.txt): only the 128 KiB-extent estimate of blockcomp.py will be reported"; cat "$OUT/btrfs_check.txt" | tail -3 >> "$LOG"; fi
else pre_warn "the btrfs helper image could not be built (see btrfs_build.txt): only the 128 KiB-extent estimate will be reported"; fi
for f in /proc/meminfo /proc/vmstat /proc/stat; do [ -r $f ] || pre_fail "$f not readable"; done
grep -q '^pgmajfault ' /proc/vmstat && grep -q '^MemAvailable:' /proc/meminfo && pre_ok "memory and I/O counters readable" || pre_fail "memory/I/O counters missing"
{ echo "== machine"; uname -a; nproc; free -g; df -h ~ | tail -1; lscpu | grep -m1 "Model name"
  echo "== wslconfig"; for w in /mnt/c/Users/*/.wslconfig; do [ -f "$w" ] && { echo "-- $w"; cat "$w"; }; done 2>/dev/null
  echo "== vm settings"; for s in swappiness dirty_ratio dirty_background_ratio vfs_cache_pressure; do echo "$s $(cat /proc/sys/vm/$s 2>/dev/null)"; done
  echo "== software"; node -v; node -p '"openssl " + process.versions.openssl'; go version 2>/dev/null; zstd -V
  echo "fabric-gateway $(node -p "require('$BENCH/node_modules/@hyperledger/fabric-gateway/package.json').version" 2>/dev/null)"
  docker version --format 'docker {{.Server.Version}}'
  for r in fabric fabric-ca fabric-lib-go; do echo "$r $(git -C ~/pqc/$r rev-parse --short HEAD 2>/dev/null) $(git -C ~/pqc/$r rev-parse --abbrev-ref HEAD 2>/dev/null)"; done
  docker images --format '{{.Repository}}:{{.Tag}} {{.ID}} {{.CreatedSince}}' | grep -E "fabric-(peer|orderer|ca):pqc|ccaas|netshoot|pqc-btrfs"
  peer version | head -4
  echo "== orderer batch settings"; grep -E '^ *(BatchTimeout|MaxMessageCount|AbsoluteMaxBytes|PreferredMaxBytes):' "$CFG"
  echo "== netem mode: ${NETEM_MODE:-unavailable}"; echo "== btrfs: ${BTRFS_OK:-unavailable}"
  echo "== clients"; sha256sum "$OUT"/tools/*.mjs; } > "$OUT/environment.txt" 2>&1
git -C "$TN" diff --stat >> "$LOG" 2>&1
log "preflight: $PRE_FAIL failed, $PRE_WARN warnings"
if [ "$MODE" = check ] || [ "$PRE_FAIL" -gt 0 ]; then
  [ "$PRE_FAIL" -gt 0 ] && log "ABORT: fix the failed checks above, then start again"
  [ "$MODE" = check ] && [ "$PRE_FAIL" = 0 ] && log "check finished: ready for 'smoke' and 'full'"
  rm -rf "$OUT"/tools; exit $(( PRE_FAIL > 0 ))
fi
trap 'rc=$?; [ -n "$CHILD" ] && kill "$CHILD" 2>/dev/null; [ -n "$SAMPLER" ] && kill "$SAMPLER" 2>/dev/null; kill $(jobs -p) 2>/dev/null; if [ "$MODIFIED" = 1 ]; then restore_defaults && log "CA files and channel capability restored to the defaults" || log "WARNING: restore_defaults failed; check configtx.yaml and organizations/fabric-ca in $TN"; fi; log "script exit (code $rc)"' EXIT
trap 'exit 143' TERM; trap 'exit 130' INT; trap 'exit 129' HUP

# ================================================================ plan and run
nM=$(printf '%s\n' $M_CONDS | grep -c .); nW=$(printf '%s\n' $W_CONDS | grep -c .)
[ -n "$NETEM_MODE" ] || nW=0
PH_PLAN[M]=$nM; PH_PLAN[W]=$(( nW * W_REPS ))
PH_PLAN[L]=$(printf '%s\n' $L_PLAN | awk -F: -v c="$L_CHUNK" '{s += int($2 / c)} END{print s+0}')
L_RUNS_LEFT=$(printf '%s\n' $L_PLAN | grep -c .)
progress "start ($nM networks in phase M, ${PH_PLAN[W]} networks in phase W, ${PH_PLAN[L]} chunks in phase L)"
STOPPED=0
for cond in $M_CONDS; do
  stop_now && { STOPPED=1; break; }
  progress "M $cond"; t_run=$(date +%s)
  run_M "$cond" || log "M $cond: run failed"
  finish_run M "$t_run" "M $cond"
done
if [ "$nW" -gt 0 ]; then
  ACTIVE="$W_CONDS"; declare -A FAILS
  for rep in $(seq 1 "$W_REPS"); do
    [ "$STOPPED" = 1 ] && break
    mapfile -t ORDER < <(printf '%s\n' $ACTIVE | shuf)
    log "=== W repetition $rep order: ${ORDER[*]}"
    for cond in "${ORDER[@]}"; do
      stop_now && { STOPPED=1; break 2; }
      progress "W $cond rep $rep"; t_run=$(date +%s)
      if run_W "$cond" "$rep"; then FAILS[$cond]=0; else
        FAILS[$cond]=$(( ${FAILS[$cond]:-0} + 1 ))
        if [ "${FAILS[$cond]}" -ge 2 ]; then
          ACTIVE=$(printf '%s\n' $ACTIVE | grep -vx "$cond" | xargs); PH_PLAN[W]=$(( PH_PLAN[W] - (W_REPS - rep) ))
          log "dropping $cond from phase W after 2 failures in a row; active: $ACTIVE"
        fi
      fi
      finish_run W "$t_run" "W $cond rep $rep"
    done
    [ -z "$ACTIVE" ] && break
  done
else
  log "phase W skipped (netem unavailable)"
fi
for item in $L_PLAN; do
  [ "$STOPPED" = 1 ] && break; stop_now && { STOPPED=1; break; }
  cond=${item%%:*}; alerts=${item##*:}
  progress "L $cond to $alerts alerts"
  run_L "$cond" "$alerts" || log "L $cond: run failed"
  L_RUNS_LEFT=$(( L_RUNS_LEFT - 1 ))
  sleep 20
done

# ================================================================ wrap up
net_down "$OUT/final_down.log"; restore_defaults && MODIFIED=0 && log "CA files and channel capability restored to the defaults"
log "summary rows: $(( $(wc -l < "$CSV") - 1 ))"
python3 -I "$OUT/tools/summarize2.py" "$OUT" > "$OUT/summary_tables.txt" 2>&1 && log "wrote summary_tables.txt" || log "summarize2.py FAILED (see summary_tables.txt)"
rm -f "$OUT/tools/self.key"
NAME=$(basename "$OUT")
tar czf ~/pqc/results/$NAME.tgz -C ~/pqc/results --exclude='blockfile_00000*' "$NAME" && log "packed: ~/pqc/results/$NAME.tgz ($(stat -c %s ~/pqc/results/$NAME.tgz) B)"
PACK=~/pqc/results/$NAME.tgz
if [ -n "$DL" ] && [ -d "$DL" ]; then
  cp ~/pqc/results/$NAME.tgz "$DL/" && cp "$OUT/summary_tables.txt" "$DL/${NAME}_summary_tables.txt" && PACK=$DL/$NAME.tgz && log "copied to $DL"
fi
log "ALL DONE - results: $PACK"
touch "$OUT/DONE"
{ echo "finished $(date '+%F %T') - total time $(hm $(( $(date +%s) - START )))"; echo "results: $PACK"; } > "$STATUS"
cat "$STATUS"
