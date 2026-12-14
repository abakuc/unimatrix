// MIT public CI adapter. All mathematical decisions and object IDs belong to Rust/Lean.
import {readFileSync,writeFileSync,mkdirSync,appendFileSync,chmodSync,realpathSync} from 'node:fs';
import {resolve,join,relative} from 'node:path';
import {fileURLToPath,pathToFileURL} from 'node:url';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {isDeepStrictEqual} from 'node:util';
import {bounded} from '../../verification/release/public-download.mjs';
const sha=b=>createHash('sha256').update(b).digest('hex');
export function select(catalogue,slug){
 if(catalogue.schema!=='unimatrix.catalogue.v1'||!Array.isArray(catalogue.proofs))throw Error('catalogue schema');
 const entries=catalogue.proofs.filter(p=>p.slug===slug);if(entries.length!==1)throw Error('unknown or ambiguous proof');
 const p=entries[0];if(!/^umx:1:package:sha256:[a-f0-9]{64}$/.test(p.package)||!/^[a-f0-9]{64}$/.test(p.inventory_sha256)||!/^https:\/\/github.com\/abakuc\/unimatrix\/releases\/download\/[a-zA-Z0-9.-]+\/$/.test(p.assets)||!p.licence||!p.assumptions?.length||p.implementation!=='not_evaluated')throw Error('catalogue binding');return p;
}
export function admitReport(report,request){
 if(report.outcome!=='accepted'||report.execution!=='performed'||report.cached!==false||report.cleanup!=='confirmed'||report.quiescence_before_cleanup!==true||!isDeepStrictEqual(report.expected,request)||report.results?.mathematical!=='passed'||report.results?.implementation!=='not_evaluated'||report.results?.specification!=='not_evaluated')throw Error('fresh bound mathematical report required');
}
export function inspectInventory(bytes,p){
 if(sha(bytes)!==p.inventory_sha256)throw Error('inventory digest');const v=JSON.parse(bytes);
 if(v.source!==p.source||v.package!==p.package||v.schema!=='unimatrix.public-knowledge-example.v1'||!Array.isArray(v.assets))throw Error('inventory binding');return v;
}
function command(bin,args,cwd){const r=spawnSync(bin,args,{cwd,encoding:'utf8',timeout:180000,maxBuffer:2*1024*1024});if(r.status!==0){console.log('UNIMATRIX_ACTION_FAILURE '+JSON.stringify({exit:r.status,diagnostic:((r.stdout??'')+(r.stderr??'')).slice(-2500)}));throw Error('command failed');}return r.stdout.trim();}
async function main(){
 if(process.env.GITHUB_ACTIONS!=='true'||process.platform!=='linux'||process.arch!=='x64')throw Error('supported GitHub Linux x86-64 runner required');
 const action=resolve(fileURLToPath(new URL('.',import.meta.url))),root=resolve(action,'../..'),work=resolve(process.env.UMX_WORK),workspace=realpathSync(process.env.GITHUB_WORKSPACE);
 const repo=process.env.GITHUB_REPOSITORY,source=process.env.GITHUB_SHA,run=process.env.GITHUB_RUN_ID,attempt=process.env.GITHUB_RUN_ATTEMPT;
 if(!/^[\w.-]+\/[\w.-]+$/.test(repo)||!/^[a-f0-9]{40}$/.test(source)||!/^\d+$/.test(run)||!/^\d+$/.test(attempt))throw Error('caller context');
 if(command('git',['rev-parse','HEAD'],workspace)!==source)throw Error('checkout must match caller revision');
 const proof=select(JSON.parse(readFileSync(join(root,'catalogue/index.json'))),process.env.UMX_PROOF);
 const output=join(work,'evidence');mkdirSync(output,{mode:0o700});
 const releaseSource='6c8b6b4d8396540cc8df52c48174df00035501dc';
 command('node',[join(root,'verification/release/public-download.mjs')],work);
 writeFileSync(join(work,'release-key'),Buffer.from(readFileSync(join(root,'verification/release/production-key.hex'),'utf8').trim(),'hex'),{mode:0o600});
 const authentication=command('node',[join(root,'verification/release/verify.mjs'),join(work,'public-release/release.dsse.json'),join(work,'release-key'),releaseSource,'0.1.0',join(work,'public-release/assets')],work);
 writeFileSync(join(output,'verifier-authentication.json'),authentication);
 const cli=join(work,'public-release/assets/unimatrix-linux-x86_64');chmodSync(cli,0o700);
 const invBytes=await bounded(proof.assets+'inventory.json',16384),inventory=inspectInventory(invBytes,proof);
 for(const name of ['convergence.bundle','request.json']){
  const entries=inventory.assets.filter(a=>a.name===name);if(entries.length!==1)throw Error('missing asset');const a=entries[0];
  if(!Number.isSafeInteger(a.size)||a.size<1||a.size>16777216)throw Error('asset bounds');
  const bytes=await bounded(proof.assets+name,a.size);if(bytes.length!==a.size||sha(bytes)!==a.sha256)throw Error('asset digest');writeFileSync(join(work,name),bytes,{mode:0o600});
 }
 writeFileSync(join(output,'knowledge-inventory.json'),invBytes);
 const request=JSON.parse(readFileSync(join(work,'request.json')));if(request.package!==proof.package)throw Error('request binding');
 const sandbox=join(work,'bwrap-build/bwrap'),installation=join(work,'lean-4.36.0-linux');
 const raw=command(cli,['verify-lean','--offline',join(work,'convergence.bundle'),'--request',join(work,'request.json'),'--installation',installation,'--sandbox',sandbox,'--sandbox-sha256',sha(readFileSync(sandbox)),'--evidence-directory',join(output,'execution')],workspace);
 const report=JSON.parse(raw);admitReport(report,request);if(!isDeepStrictEqual(report,JSON.parse(readFileSync(join(output,'execution/result.json')))))throw Error('retained report mismatch');
 const subject={schema:'unimatrix.ci-source.v1',repository:repo,commit:source,tree:command('git',['rev-parse','HEAD^{tree}'],workspace)};
 const subjectPath=join(output,'subject.json');writeFileSync(subjectPath,JSON.stringify(subject));const subjectId=command(cli,['id','subject',subjectPath],workspace);
 let observation={classification:'not_evaluated'};
 if(process.env.UMX_TEST_REPORT){
  const file=realpathSync(resolve(workspace,process.env.UMX_TEST_REPORT)),rel=relative(workspace,file);if(rel.startsWith('..')||rel==='')throw Error('test report outside workspace');
  const bytes=readFileSync(file);if(bytes.length>4*1024*1024)throw Error('test report limit');
  const rows=bytes.toString('utf8').trim().split('\n').map(s=>JSON.parse(s));if(!rows.length||rows.some(r=>r.Action==='fail')||!rows.some(r=>r.Action==='pass'&&r.Package&&!r.Test))throw Error('missing or failed test observation');
  observation={classification:'caller_supplied_test_report',sha256:sha(bytes),passed_cases:rows.filter(r=>r.Action==='pass'&&r.Test).length,independently_reproduced:false};
 }
 const registration={schema:'unimatrix.project-verification-reference.v1',proof:proof.package,proof_slug:proof.slug,subject:subjectId,repository:repo,commit:source,run:`https://github.com/${repo}/actions/runs/${run}`,attempt:Number(attempt),mathematical:'project_reported_pass',implementation:'not_evaluated',specification:'not_evaluated',empirical:observation,report_sha256:sha(Buffer.from(raw)),execution_id:report.execution_id,cleanup:report.cleanup,cached:report.cached,independent_operator_verification:false,publication:'requires_explicit_review',evidence_retention_days:30};
 writeFileSync(join(output,'registration.json'),JSON.stringify(registration,null,2)+'\n');
 const evidenceId=command(cli,['id','evidence',join(output,'registration.json')],workspace);
 appendFileSync(process.env.GITHUB_OUTPUT,`evidence-directory=${output}\npackage=${proof.package}\nevidence=${evidenceId}\n`);
 appendFileSync(process.env.GITHUB_STEP_SUMMARY,`## Unimatrix: ${proof.name}\n\nProof replay: passed. Implementation correctness: not evaluated.\n\nEvidence belongs to **${repo}**, run ${run}. Registration requires explicit public disclosure review.\n\nPackage: \`${proof.package}\`\n\n${proof.assumptions.map(a=>'- '+a).join('\n')}\n`);
 console.log('UNIMATRIX_PROJECT_RESULT '+JSON.stringify({...registration,evidence:evidenceId}));
}
if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href)await main();
