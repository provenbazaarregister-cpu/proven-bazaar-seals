// Checks the seals in this folder: node check.mjs            (Node 18 or newer; no network, nothing to install)
// Every seal is SHA-256 of its six lines, holds the seal of the day before, and its root is the root of its 64 bucket roots. From 27 December 2026 on
// seals are signed (Ed25519, public-key.txt). The .ots files are standard OpenTimestamps files for the .txt files: check them with `ots verify`.
// seals/details has the second seal of each day since January 2027, the seal of the details: SHA-256 of its seven lines, a chain of its own, and the last line
// is the first seal of the same day.
import { createHash, createPublicKey, verify } from 'node:crypto';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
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
let wrong = 0;
/** One chain: its folder, the lines of its seals, its 64 roots, what is signed. -> { how many days, how many signed, the seals by day } */
function chain({ folder, lines, roots, signs, number, more = () => [] }) {
  let before = null;
  let signed = 0;
  const seals = new Map();
  for (const file of readdirSync(new URL(folder, here)).filter((f) => f.endsWith('.json')).sort()) {
    const s = JSON.parse(read(`${folder}${file}`));
    const text = read(`${folder}${s.day}.txt`);
    const faults = [];
    if (sha(text).toString('hex') !== s.seal) faults.push(`the seal is not the hash of its ${number} lines`);
    if (text !== lines(s).join('\n')) faults.push(`the ${number} lines say something else`);
    if (tree(s[roots].map((r) => Buffer.from(r, 'hex'))).toString('hex') !== s.root) faults.push('the root does not follow from the roots below it');
    if (before && s.previous_seal !== before.seal) faults.push(`it does not hold the seal of ${before.day}`);
    if (before && Date.parse(s.day) - Date.parse(before.day) !== 86400000) faults.push(`days are missing after ${before.day}`);
    if (s.signature) {
      if (s.key_id !== keyId) faults.push(`signed with another key (${s.key_id})`);
      else if (!verify(null, Buffer.from(`${signs}\n${s.day}\n${s.seal}`), key, Buffer.from(s.signature, 'base64'))) faults.push('the signature does not hold');
      else signed++;
    }
    faults.push(...more(s));
    if (faults.length) { wrong++; console.log(`${folder}${s.day}: ${faults.join('; ')}`); }
    before = s;
    seals.set(s.day, s.seal);
  }
  return { signed, seals };
}
const first = chain({ folder: 'seals/', number: 'six', roots: 'bucket_roots', signs: 'proven-bazaar-seal-signature-v1', lines: (s) => ['proven-bazaar-seal-v2', s.day, s.results, s.gaps, s.root, s.previous_seal] });
let said = `${first.seals.size} days, ${first.signed} signed`;
if (existsSync(new URL('seals/details/', here))) {
  const second = chain({
    folder: 'seals/details/', number: 'seven', roots: 'branch_roots', signs: 'proven-bazaar-details-signature-v1',
    lines: (s) => ['proven-bazaar-details-v1', s.day, s.lines, s.gaps, s.root, s.previous_seal, s.seal_of_results],
    more: (s) => (first.seals.get(s.day) === s.seal_of_results ? [] : ['it does not hold the first seal of its day']),
  });
  said += `; of the second seal ${second.seals.size} days, ${second.signed} signed`;
}
console.log(`${said}, ${wrong} with faults`);
process.exitCode = wrong ? 1 : 0;
