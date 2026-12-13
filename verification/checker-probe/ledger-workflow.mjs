// Reviewed first-party integration fixture. No arbitrary source submission service.
import {spawnSync} from 'node:child_process';
import {mkdirSync,readFileSync,writeFileSync,openSync,closeSync,mkdtempSync,rmSync} from 'node:fs';
import {resolve,join} from 'node:path';
import {tmpdir} from 'node:os';
import {createHash} from 'node:crypto';
import {ledgerHistory} from './ledger-history.mjs';
import {ledgerJobs} from './ledger-jobs.mjs';
import {ledgerRecovery} from './ledger-recovery.mjs';
import {foundationalRoots} from './export-roots.mjs';
if(process.env.GITHUB_ACTIONS!=='true')throw new Error('remote qualification only');
const repo=resolve('.'),root=resolve('research-evidence'),demo=join(root,'ledger-workflow');mkdirSync(demo,{mode:0o700});
const binary=resolve('target/release/unimatrix'),toolBin=process.env.LEAN_PROBE_BIN,lake=join(toolBin,'lake');
const sandbox=resolve(process.env.BWRAP_PROBE_BIN),installation=resolve(toolBin,'..');
const sha=bytes=>createHash('sha256').update(bytes).digest('hex');
const json=value=>Buffer.from(JSON.stringify(value));
const cases=[];
function offline(name,command,args,{cwd=demo,exit=0,fd,error}={}) {
  const r=spawnSync('sudo',['unshare','--net','--','runuser','-u','runner','--','env',`PATH=${toolBin}:/usr/bin:/bin`,
    'timeout','180',command,...args],{cwd,env:{PATH:'/usr/bin:/bin',LANG:'C.UTF-8'},encoding:'utf8',
    stdio:fd===undefined?undefined:['ignore',fd,'pipe'],maxBuffer:1024*1024,timeout:190000});
  writeFileSync(join(demo,`${name}.log`),`${r.stdout??''}\n${r.stderr??''}`);
  if(r.status!==exit)throw new Error(`${name}: exit ${r.status}: ${r.stderr??''}`);
  if(error && JSON.parse(r.stderr).error!==error)throw new Error(`${name}: unexpected failure reason`);
  cases.push({name,exit:r.status,network_disabled:true,...(error?{error}: {})});return r.stdout;
}
const cli=(name,args,options)=>offline(name,binary,args,options);
const objects=join(root,'transport-objects');
function put(kind,bytes) {
  const file=join(demo,`${kind}-${sha(bytes)}.input`);writeFileSync(file,bytes);
  const id=cli(`id-${kind}-${sha(bytes).slice(0,8)}`,['id','--profile','2',kind,file]).trim();
  writeFileSync(join(objects,`${kind}-${id.split(':').at(-1)}`),bytes);return id;
}
function pack(name,manifest) {
  const file=join(demo,`${name}-manifest.json`),bundle=join(demo,`${name}.bundle`);writeFileSync(file,json(manifest));
  const id=cli(`pack-${name}`,['pack','--profile','2',file,objects,bundle]).trim();
  writeFileSync(join(objects,`package-${id.split(':').at(-1)}`),json(manifest));
  const request={package:id,proof:manifest.proofs[0],statement:manifest.statements[0],policy:manifest.policy,
    configuration:manifest.environment.configuration,dependencies:manifest.environment.dependencies,toolchain:manifest.environment.toolchain};
  const requestFile=join(demo,`${name}-request.json`);writeFileSync(requestFile,json(request));
  return {id,bundle,request,requestFile};
}
function replay(name,packet) {
  const output=cli(`replay-${name}`,['verify-lean','--offline',packet.bundle,'--request',packet.requestFile,
    '--installation',installation,'--sandbox',sandbox,'--sandbox-sha256',sha(readFileSync(sandbox)),
    '--evidence-directory',join(demo,`execution-${name}`)]);
  const report=JSON.parse(output);
  if(report.outcome!=='accepted'||report.cleanup!=='confirmed'||report.cached!==false||report.results.implementation!=='not_evaluated')throw new Error('replay scope mismatch');
  return report;
}
const source=readFileSync('verification/aeneas/pilot/src/lib.rs');
const subject=put('subject',source);
const originalManifest=JSON.parse(readFileSync(join(root,'installation-upstream-manifest.json')));
originalManifest.name='ledger.transfer.conservation';originalManifest.subjects=[subject];
originalManifest.specifications=[put('specification',readFileSync('examples/ledger/conservation.allium'))];
const original=pack('original',originalManifest),originalBytes=readFileSync(original.bundle),originalHash=sha(originalBytes);
const originalReport=replay('original',original);
const forkBundle=join(demo,'fork.bundle');
const fork=JSON.parse(cli('fork',['fork','--offline',original.bundle,'--expect',original.id,'--name','ledger.transfer.non-negative','--output',forkBundle]));
const forkManifest={...originalManifest,name:'ledger.transfer.non-negative',parents:[original.id]};
writeFileSync(join(objects,`package-${fork.package.split(':').at(-1)}`),json(forkManifest));
// Extend the original theorem set using the reviewed source, with the same checker.
const leanDir=join(demo,'extended-source');mkdirSync(leanDir);
const extendedSource=readFileSync('examples/ledger/Extended.lean');
for(const module of ['Challenge','Solution'])writeFileSync(join(leanDir,`${module}.lean`),extendedSource);
writeFileSync(join(leanDir,'lakefile.toml'),'name = "unimatrix_ledger_example"\nversion = "0.1.0"\n[[lean_lib]]\nname = "Challenge"\n[[lean_lib]]\nname = "Solution"\n');
const names=['transfer_preserves_balance','transfer_preserves_non_negative'];
const policy={schema:'unimatrix.lean-export-policy.v1',theorem_names:names,permitted_axioms:['Classical.choice','Quot.sound','propext']};
writeFileSync(join(leanDir,'config.json'),json({challenge_module:'Challenge',solution_module:'Solution',theorem_names:names,permitted_axioms:policy.permitted_axioms}));
offline('extended-manifest',lake,['update'],{cwd:leanDir});
const checked=offline('extended-source-check',lake,['comparator','--config','config.json'],{cwd:leanDir});
if(!checked.includes('Your solution is okay!'))throw new Error('extended source not accepted');
const exports={};
for(const module of ['Challenge','Solution']) {
  const path=join(demo,`extended-${module}.export`),fd=openSync(path,'wx',0o600);
  try {offline(`export-${module}`,lake,['env','leanexport',module,'--',...names,...foundationalRoots],{cwd:leanDir,fd});}
  finally {closeSync(fd);}
  exports[module]=readFileSync(path);
}
const extendedManifest={...forkManifest,parents:[fork.package],
  proofs:[put('proof',exports.Solution)],statements:[put('statement',exports.Challenge)],policy:put('policy',json(policy)),
  specifications:[put('specification',readFileSync('examples/ledger/non-negative.allium'))]};
const extended=pack('extended',extendedManifest);
// Check preservation of the original registered theorem, not just the new declaration.
const originalConfig=join(demo,'original-comparison.json');writeFileSync(originalConfig,json({challenge_module:'Challenge',solution_module:'Solution',theorem_names:['transfer_preserves_balance'],permitted_axioms:policy.permitted_axioms}));
const preservation=offline('original-statement-preserved',lake,['comparator','--config',originalConfig,
  '--challenge-from-export',join(root,'valid-Challenge.export'),'--solution-from-export',join(demo,'extended-Solution.export')],{cwd:leanDir});
if(!preservation.includes('Your solution is okay!')||/Building |Exporting /.test(preservation))throw new Error('original registered statement changed');
// Execute tests of the exact subject; attachment itself will still report submitted.
const cargo=join(process.env.HOME,'.cargo/bin/cargo');
offline('implementation-tests',cargo,['test','--locked','--offline','-p','unimatrix-core','--test','ledger_pilot'],{cwd:repo});
const testLog=readFileSync(join(demo,'implementation-tests.log'));
if(!source.equals(readFileSync('verification/aeneas/pilot/src/lib.rs')))throw new Error('implementation source changed');
const evidenceFile=join(demo,'implementation-evidence.json');
writeFileSync(evidenceFile,json({schema:'unimatrix.example-test-evidence.v1',subject,source_commit:process.env.GITHUB_SHA,
  method:'Rust property and boundary tests',command:['cargo','test','--locked','--offline','-p','unimatrix-core','--test','ledger_pilot'],
  exit:0,log_sha256:sha(testLog),limitations:['same operator','not independently reproduced','not a production ledger']}));
const finalBundle=join(demo,'with-evidence.bundle');
const attached=JSON.parse(cli('attach-evidence',['evidence','add','--offline',extended.bundle,'--expect',extended.id,'--subject',subject,'--file',evidenceFile,'--output',finalBundle]));
if(attached.new_evidence!=='submitted'||attached.results.empirical!=='not_evaluated')throw new Error('attachment overstated assurance');
const finalRequest={...extended.request,package:attached.package},finalRequestFile=join(demo,'final-request.json');writeFileSync(finalRequestFile,json(finalRequest));
const final={id:attached.package,bundle:finalBundle,request:finalRequest,requestFile:finalRequestFile};
const finalReport=replay('final',final);
if(finalReport.execution_id===originalReport.execution_id)throw new Error('execution identity reused');
const lineage=JSON.parse(cli('lineage',['lineage','--offline',final.bundle,'--expect',final.id]));
if(lineage.nodes.length!==4||lineage.nodes.some(n=>JSON.stringify(n.licence)!==JSON.stringify(originalManifest.licence)))throw new Error('lineage or attribution lost');
if(sha(readFileSync(original.bundle))!==originalHash)throw new Error('parent mutated');
const store=join(demo,'store'),exported=join(demo,'offline.bundle');
cli('store-init',['store','init',store]);
for(const [name,status] of [['pin','stored'],['repin','existing_valid']]) {
  const result=JSON.parse(cli(name,['pin','--offline',final.bundle,'--expect',final.id,'--store',store]));
  if(result.storage!==status)throw new Error('storage result mismatch');
}
cli('export-bundle',['export',final.id,'--store',store,'--output',exported]);
const verified=JSON.parse(cli('verify-export',['verify','--offline',exported,'--expect',final.id]));
if(verified.results.mathematical!=='not_evaluated')throw new Error('integrity inherited mathematics');
const recovery=ledgerRecovery({cli,replay,demo,final,exported,finalReport});
let history;
const keyDir=mkdtempSync(join(tmpdir(),'unimatrix-ledger-key-'));
try {
  const seed=join(keyDir,'seed'),publicKey=join(demo,'public-key'),envelope=join(demo,'attestation.dsse.json');
  writeFileSync(seed,Buffer.from('9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60','hex'),{mode:0o600});
  cli('public-key',['export-public-key',seed,'--output',publicKey]);
  cli('sign-report',['sign-report',join(demo,'execution-final','result.json'),'--request',finalRequestFile,'--key',seed,'--output',envelope]);
  const signature=JSON.parse(cli('verify-report',['verify-report',envelope,'--request',finalRequestFile,'--public-key',publicKey]));
  if(signature.provenance_signature!=='passed'||signature.results.mathematical!=='not_evaluated')throw new Error('signature conflated with mathematics');
  cli('wrong-report-subject',['verify-report',envelope,'--request',original.requestFile,'--public-key',publicKey],{exit:2,error:'report_binding_mismatch'});
  const reports=join(demo,'reports.json');
  writeFileSync(reports,JSON.stringify([{key:'ed25519:'+readFileSync(publicKey).toString('hex'),envelope_base64:readFileSync(envelope).toString('base64')}]));
  const inspection=JSON.parse(cli('inspect-authenticated-report',['reports','inspect','--request',finalRequestFile,'--reports',reports]));
  if(inspection.inspection.finding!=='no_differing_claims'||inspection.inspection.mathematical.claims.join()!=='passed'||inspection.results.mathematical!=='not_evaluated'||inspection.execution!=='not_performed')throw new Error('inspection inherited native mathematics');
  history=ledgerHistory({cli,demo,keyDir,seed,publicKey,original,final,envelope});
} finally {rmSync(keyDir,{recursive:true,force:true});}
const jobs=await ledgerJobs({cli,demo,final,installation,sandbox,sandboxDigest:sha(readFileSync(sandbox))});
const result={jobs,history,recovery,source:process.env.GITHUB_SHA,original:original.id,fork:fork.package,extended:extended.id,final:final.id,
  subject,original_bundle_sha256:originalHash,portable_bundle_sha256:sha(readFileSync(exported)),lineage_nodes:4,
  mathematical:'fresh native checks accepted original and extended statements',implementation:'test evidence submitted',
  specification_mapping:'not formally refined',separate_sandbox_executions:3,infrastructure_diversity:'not established',independent_operators:0,cases};
writeFileSync(join(demo,'result.json'),JSON.stringify(result,null,2)+'\n');console.log('UNIMATRIX_LEDGER_WORKFLOW '+JSON.stringify(result));
