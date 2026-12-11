// Transport fixture only: integrity checking does not adopt the research verdict.
import {spawnSync} from 'node:child_process';
import {mkdirSync, readFileSync, writeFileSync, existsSync} from 'node:fs';
import {resolve, join} from 'node:path';
import {createHash} from 'node:crypto';

const binary = resolve('target/release/unimatrix');
const root = resolve('research-evidence');
const objects = join(root,'transport-objects'); mkdirSync(objects);
const call = (...args) => spawnSync(binary,args,{encoding:'utf8',maxBuffer:65536,timeout:30000});
const identity = (kind,bytes) => {
  const name = Buffer.from(kind); const length = Buffer.alloc(2); length.writeUInt16BE(name.length);
  const size = Buffer.alloc(8); size.writeBigUInt64BE(BigInt(bytes.length));
  return `umx:1:${kind}:sha256:`+createHash('sha256').update(Buffer.from('unimatrix\0v1\0')).update(length).update(name).update(size).update(bytes).digest('hex');
};
const put = (kind,bytes) => {
  const file = join(root,`transport-${kind}.input`); writeFileSync(file,bytes);
  const r = call('id','--profile','2',kind,file);
  const id = r.stdout.trim();
  if (r.status !== 0 || id !== identity(kind,bytes)) throw new Error(`independent identity mismatch: ${kind}`);
  writeFileSync(join(objects,`${kind}-${id.split(':').at(-1)}`),bytes); return id;
};
const json = value => Buffer.from(JSON.stringify(value));
const configuration = put('configuration',json({purpose:'proof export transport fixture',specification_mapping:'not_evaluated',implementation:'not_evaluated'}));
const dependencies = put('dependency',readFileSync('verification/checker-probe/LEAN-LICENSE'));
const toolchain = put('toolchain',json({kind:'external-local-toolchain',version:'Lean 4.36.0',archive_sha256:'2b7ab1ed8b92d2e6abfaf41344823b510064dbc9c0260cac73eb496ab2dea6eb',availability:'must be preserved separately for checker replay'}));
const policy = put('policy',readFileSync(join(root,'valid','config.json')));
const proof = put('proof',readFileSync(join(root,'valid-Solution.export')));
const specification = put('specification',readFileSync('specs/allium/local-verification.allium'));
const statement = put('statement',readFileSync(join(root,'valid-Challenge.export')));
const manifest = {dependencies:[],environment:{configuration,dependencies,toolchain},evidence:[],
  licence:{attribution:['Abakuc: original transport fixture, MIT','Microsoft Corporation and Lean contributors: exported Lean/Std definitions, Apache-2.0; see dependency licence artifact and upstream v4.36.0'],expression:'MIT AND Apache-2.0'},
  name:'unimatrix.checker.transport-fixture',parents:[],policy,proofs:[proof],schema:'unimatrix.package.v1',specifications:[specification],statements:[statement],subjects:[]};
const manifestFile = join(root,'transport-manifest.json'); writeFileSync(manifestFile,json(manifest));
const compactFile = join(root,'compact.bundle');
const compact = call('pack',manifestFile,objects,compactFile);
if (compact.status !== 2 || existsSync(compactFile)) throw new Error('compact profile accepted oversized proof');
const bundle = join(root,'proof-terms.bundle');
const packed = call('pack','--profile','2',manifestFile,objects,bundle);
const expected = identity('package',json(manifest));
if (packed.status !== 0 || packed.stdout.trim() !== expected) throw new Error('package identity mismatch');
const verified = spawnSync('sudo',['unshare','--net','--','runuser','-u','runner','--',binary,'verify','--offline',bundle,'--expect',expected],{encoding:'utf8',maxBuffer:65536,timeout:30000});
if (verified.status !== 0) throw new Error('offline transport verification failed');
const report = JSON.parse(verified.stdout);
if (report.bundle_profile !== 2 || report.results.integrity !== 'passed' || report.results.mathematical !== 'not_evaluated') throw new Error('verification dimensions were conflated');
const math = call('verify','--offline',bundle,'--expect',expected,'--require-mathematical');
if (math.status !== 3) throw new Error('unimplemented native mathematical adapter did not fail closed');
const result = {source:process.env.GITHUB_SHA,package:expected,bundle_sha256:createHash('sha256').update(readFileSync(bundle)).digest('hex'),
  verifier_sha256:createHash('sha256').update(readFileSync(binary)).digest('hex'),profile:2,integrity:report.results.integrity,
  native_mathematical:'not_implemented',specification_mapping:'not_evaluated',scope:'transport fixture; not a qualified ledger specification or implementation'};
writeFileSync(join(root,'transport-result.json'),JSON.stringify(result,null,2)+'\n');
console.log('UNIMATRIX_TRANSPORT_FIXTURE '+JSON.stringify(result));
