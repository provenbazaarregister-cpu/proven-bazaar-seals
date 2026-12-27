// Checks the seals in this folder: node check.mjs            (Node 18 or newer; no network, nothing to install)
// Every seal is SHA-256 of its six lines, holds the seal of the day before, and its root is the root of its 64 bucket roots. From 27 December 2026 on
// seals are signed (Ed25519, public-key.txt). The .ots files are standard OpenTimestamps files for the .txt files: check them with `ots verify`.
import { createHash, createPublicKey, verify } from 'node:crypto';
import { readdirSync, readFileSync } from 'node:fs';
const sha = (...parts) => { const h = createHash('sha256'); for (const p of parts) h.update(p); return h.digest(); };
const here = new URL('./', import.meta.url);
const read = (name) => readFileSync(new URL(name, here), 'utf8');
/** RFC 6962: the tree is split at the largest power of two that is smaller than the number of nodes. */
const tree = (nodes) => {
  if (nodes.length === 1) return nodes[0];
  let k = 1;
  while (k * 2 < nodes.length) k *= 2;
  return sha(Buffer.from([1]), tree(nodes.slice(0, k)), tree(nodes.slice(k)));
};
const raw = Buffer.from(read('public-key.txt').trim(), 'base64');
const key = createPublicKey({ key: Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), raw]), format: 'der', type: 'spki' });
const keyId = sha(raw).toString('hex').slice(0, 16);
let before = null;
let wrong = 0;
let signed = 0;
const days = readdirSync(new URL('seals/', here)).filter((f) => f.endsWith('.json')).sort();
for (const file of days) {
  const s = JSON.parse(read(`seals/${file}`));
  const text = read(`seals/${s.day}.txt`);
  const faults = [];
  if (sha(text).toString('hex') !== s.seal) faults.push('the seal is not the hash of its six lines');
  if (text !== ['proven-bazaar-seal-v2', s.day, s.results, s.gaps, s.root, s.previous_seal].join('\n')) faults.push('the six lines say something else');
  if (tree(s.bucket_roots.map((r) => Buffer.from(r, 'hex'))).toString('hex') !== s.root) faults.push('the root does not follow from the bucket roots');
  if (before && s.previous_seal !== before.seal) faults.push(`it does not hold the seal of ${before.day}`);
  if (before && Date.parse(s.day) - Date.parse(before.day) !== 86400000) faults.push(`days are missing after ${before.day}`);
  if (s.signature) {
    if (s.key_id !== keyId) faults.push(`signed with another key (${s.key_id})`);
    else if (!verify(null, Buffer.from(`proven-bazaar-seal-signature-v1\n${s.day}\n${s.seal}`), key, Buffer.from(s.signature, 'base64'))) faults.push('the signature does not hold');
    else signed++;
  }
  if (faults.length) { wrong++; console.log(`${s.day}: ${faults.join('; ')}`); }
  before = s;
}
console.log(`${days.length} days, ${signed} signed, ${wrong} with faults`);
process.exitCode = wrong ? 1 : 0;
