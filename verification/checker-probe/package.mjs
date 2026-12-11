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
const policy = put('policy',json({schema:'unimatrix.lean-export-policy.v1',theorem_names:['transfer_preserves_balance'],permitted_axioms:['Classical.choice','Quot.sound','propext']}));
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
if (math.status !== 3) throw new Error('unspecified mathematical runtime did not fail closed');
const request = {package:expected,proof,statement,policy,configuration,dependencies,toolchain};
const requestFile = join(root,'check-request.json'); writeFileSync(requestFile,json(request));
const prepared = call('prepare-check','--offline',bundle,'--request',requestFile);
if (prepared.status !== 0) throw new Error('native bound preflight failed');
const plan = JSON.parse(prepared.stdout);
if (plan.execution !== 'not_performed' || plan.results.mathematical !== 'not_evaluated' ||
    Object.entries(request).some(([k,v])=>plan.expected[k] !== v)) throw new Error('preflight scope or binding mismatch');
writeFileSync(join(root,'preflight.json'),prepared.stdout);
const toolBin = process.env.LEAN_PROBE_BIN;
if (!toolBin) throw new Error('explicit replay toolchain required');
const replay = {};
for (const name of ['valid','weakened']) {
  const dir = join(root,`offline-${name}`);
  writeFileSync(join(dir,'native-config.json'),json(plan.comparator_configuration));
  const checked = spawnSync('sudo',['unshare','--net','--','runuser','-u','runner','--','env',
    `PATH=${toolBin}:/usr/bin:/bin`,'timeout','180',join(toolBin,'lake'),'comparator','--config','native-config.json',
    '--challenge-from-export','challenge.export','--solution-from-export','solution.export'],
    {cwd:dir,env:{PATH:'/usr/bin:/bin',HOME:process.env.HOME,LANG:'C.UTF-8'},encoding:'utf8',maxBuffer:8*1024*1024,timeout:190000});
  const log = `${checked.stdout ?? ''}\n${checked.stderr ?? ''}`;
  writeFileSync(join(root,`native-policy-${name}.log`),log);
  const matches = name === 'valid' ? checked.status === 0 && log.includes('Your solution is okay!')
    : checked.status === 1 && log.includes("Challenge and solution theorem statement do not match: 'transfer_preserves_balance'");
  if (!matches || /Resolving dependencies|Building |Exporting /.test(log)) throw new Error(`native policy replay failed: ${name}`);
  replay[name] = {exit:checked.status,expected_result_observed:true,network_disabled:true,source_free:true};
}
console.log('UNIMATRIX_PREFLIGHT_RESEARCH '+JSON.stringify({source:process.env.GITHUB_SHA,package:expected,
  native_execution:'not_performed',external_research_replay:replay,production_sandbox:'not_qualified'}));
const result = {source:process.env.GITHUB_SHA,package:expected,bundle_sha256:createHash('sha256').update(readFileSync(bundle)).digest('hex'),
  verifier_sha256:createHash('sha256').update(readFileSync(binary)).digest('hex'),profile:2,integrity:report.results.integrity,
  native_mathematical:'not_performed_by_integrity_command',specification_mapping:'not_evaluated',scope:'transport fixture; not a qualified ledger specification or implementation'};
writeFileSync(join(root,'transport-result.json'),JSON.stringify(result,null,2)+'\n');
console.log('UNIMATRIX_TRANSPORT_FIXTURE '+JSON.stringify(result));
