// Node 22: node --experimental-strip-types conformance/feed-vectors.mts
// Fixed byte examples only. The review and policy are placeholders, so these
// checks cannot establish publication authority or a complete package.
import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
import { readFileSync } from 'node:fs';

type Signed = {
  id: string;
  public_key_hex: string;
  pae_base64: string;
  envelope: { payload: string; payloadType: string; signatures: { sig: string }[] };
};
type Vectors = {
  leaves: string[];
  intent: Signed;
  first: Signed;
  second: Signed;
  fork: Signed;
  inclusion_index_1_size_2: string[];
  consistency_1_to_2: string[];
};
const read = (name: string) => readFileSync(new URL(name, import.meta.url), 'utf8');
const vectors: Vectors = JSON.parse(read('./feed-vectors.json'));
const publisher = '22fc297792f0b6ffc0bfcfdb7edb0c0aa14e025a365ec0e342e86e3829cb74b6';
const operator = 'd4eec1869fb1b8a4e817516ad5a931557cb56805c3eb16e8f3a803d647df7869';
const intentType = 'application/vnd.unimatrix.publication-intent.v1+json';
const checkpointType = 'application/vnd.unimatrix.checkpoint.v1+json';

async function hash(...parts: Uint8Array[]) {
  return Buffer.from(await webcrypto.subtle.digest('SHA-256', Buffer.concat(parts)));
}

async function id(kind: 'package' | 'policy' | 'evidence' | 'checkpoint', bytes: Uint8Array) {
  const tag = Buffer.from(kind);
  const n = Buffer.alloc(2);
  const len = Buffer.alloc(8);
  n.writeUInt16BE(tag.length);
  len.writeBigUInt64BE(BigInt(bytes.length));
  const digest = await hash(Buffer.from('unimatrix\0v1\0'), n, tag, len, bytes);
  return `umx:1:${kind}:sha256:${digest.toString('hex')}`;
}

function decode(text: string) {
  const bytes = Buffer.from(text, 'base64');
  assert.equal(bytes.toString('base64'), text, 'noncanonical base64');
  return bytes;
}

function pae(type: string, payload: Uint8Array) {
  const header = `DSSEv1 ${Buffer.byteLength(type)} ${type} ${payload.length} `;
  return Buffer.concat([Buffer.from(header), payload]);
}

async function check(record: Signed, kind: 'evidence' | 'checkpoint', expected: object) {
  const intent = kind === 'evidence';
  const key = intent ? publisher : operator;
  const type = intent ? intentType : checkpointType;
  const env = record.envelope;
  assert.equal(record.public_key_hex, key);
  assert.equal(env.payloadType, type);
  assert.equal(env.signatures.length, 1);
  const payload = decode(env.payload);
  assert.deepEqual(payload, Buffer.from(JSON.stringify(expected)), 'signed binding');
  assert.equal(record.id, await id(kind, payload));
  const message = pae(type, payload);
  assert.deepEqual(message, decode(record.pae_base64));
  const signature = decode(env.signatures[0].sig);
  assert.equal(signature.length, 64);
  const verify = async (pin: string, data: typeof message, sig = signature) => {
    const trusted = await webcrypto.subtle.importKey(
      'raw', Buffer.from(pin, 'hex'), 'Ed25519', false, ['verify'],
    );
    return webcrypto.subtle.verify('Ed25519', trusted, sig, data);
  };
  assert.equal(await verify(key, message), true);
  assert.equal(await verify(intent ? operator : publisher, message), false);
  assert.equal(await verify(key, pae(intent ? checkpointType : intentType, payload)), false);
  const changed = Buffer.from(signature);
  changed[0] ^= 1;
  assert.equal(await verify(key, message, changed), false);
  assert.equal(await verify(key, pae(type, Buffer.concat([payload, Buffer.of(10)]))), false);
  assert.throws(() => decode(env.payload + '\n'), /noncanonical base64/);
}

const a = read('./retrieval.expected').trim();
const b = await id('package', Buffer.from('fixture-B'));
assert.deepEqual(vectors.leaves, [a, b]);
const intent = {
  expires_at: 100,
  not_before: 10,
  package: a,
  policy: await id('policy', Buffer.from('policy')),
  registry: 'registry:' + 'a'.repeat(64),
  review: await id('evidence', Buffer.from('review')),
  rights: 'redistribution_permitted',
  schema: 'unimatrix.publication-intent.v1',
};
await check(vectors.intent, 'evidence', intent);
const inWindow = (time: number) => intent.not_before <= time && time < intent.expires_at;
assert.deepEqual([9, 10, 99, 100].map(inWindow), [false, true, true, false]);
await assert.rejects(check(vectors.intent, 'evidence', { ...intent, package: b }), /signed binding/);

const leaf = (value: string) => hash(Buffer.of(0), Buffer.from(value));
const parent = (left: Uint8Array, right: Uint8Array) => hash(Buffer.of(1), left, right);
const checkpoint = (root: Buffer, size: number) => ({
  log: 'log:' + '1'.repeat(64),
  root: 'sha256:' + root.toString('hex'),
  schema: 'unimatrix.checkpoint.v1',
  size,
});
const left = await leaf(a);
const right = await leaf(b);
const root = await parent(left, right);
const first = checkpoint(left, 1);
const fork = checkpoint(right, 1);
await check(vectors.first, 'checkpoint', first);
await check(vectors.second, 'checkpoint', checkpoint(root, 2));
await check(vectors.fork, 'checkpoint', fork);
assert.equal(first.log, fork.log);
assert.equal(first.size, fork.size);
assert.notEqual(first.root, fork.root);

// For these exact positions each proof consumes one sibling on a fixed side.
function sibling(path: string[]) {
  assert.equal(path.length, 1, 'path length');
  assert.match(path[0], /^sha256:[0-9a-f]{64}$/);
  return Buffer.from(path[0].slice(7), 'hex');
}
const inclusion = vectors.inclusion_index_1_size_2;
const consistency = vectors.consistency_1_to_2;
assert.deepEqual(await parent(sibling(inclusion), right), root);
assert.deepEqual(await parent(left, sibling(consistency)), root);
assert.notDeepEqual(await parent(sibling(consistency), right), root);
assert.notDeepEqual(await parent(left, sibling(inclusion)), root);
assert.notDeepEqual(await parent(sibling(inclusion), await leaf(b + '\n')), root);
assert.throws(() => sibling([]), /path length/);
assert.throws(() => sibling([...inclusion, ...consistency]), /path length/);
console.log('TypeScript feed vectors matched. Publication and qualification unevaluated.');
