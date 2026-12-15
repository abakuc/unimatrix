// Public knowledge release adapter. Executes no downloaded assets or proof source.
import {readFileSync,readdirSync,lstatSync,writeFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {pathToFileURL} from 'node:url';
export const filenames=['LEAN-LICENSE','LICENSE','README.md','Finance.lean','Ledger.lean','finance-allocation.bundle','request.json','allocation.allium','allocation.initial.json'].sort();
const hash=b=>createHash('sha256').update(b).digest('hex');
export function admitFinance(context,proof,manifest){
 if(context.repo!=='abakuc/unimatrix'||context.ref!=='refs/heads/main'||context.actor!=='85080'||!/^[a-f0-9]{40}$/.test(context.source))throw Error('authority');
 if(proof.candidate!==context.source||proof.control!=='782488497f31927a47cc54c504400b37ec2badcf'||proof.evaluator!=='f01cced84a206cb1085411bfb3b7c5b16690be53'||proof.prepare_step_outcome!=='success'||proof.gate_step_outcome!=='success'||proof.model_error!==null||proof.model_result_status!=='checked'||proof.model_count!==JSON.parse(manifest).length||proof.model_count<28||proof.receipt?.coordinator_sha256!=='sha256:ab6d4fe8c6ad99debcc1411aca3bd6f4a0aad9f40a249f07fedced94a7c7f500'||proof.receipt?.status!=='checked'||proof.receipt?.cleanup!=='confirmed'||proof.receipt?.network!=='none'||proof.receipt?.source_commits?.unimatrix!==context.source||proof.receipt?.evaluator_sha256!=='sha256:01052514a188b5915c64f06ef776d47fcd68217c8c3ae872bdf9999ff2f8f126'||proof.receipt?.required_manifest_sha256!=='sha256:4f9fef44e63b2b1734e1f0a6881ef77c3fdf0e244efd5d22d72404eef90611e8'||proof.receipt?.manifest_sha256!=='sha256:'+hash(manifest))throw Error('qualified exact source');
}

export function inventory(bytes,source,names){
 const v=JSON.parse(bytes);
 if(v.schema!=='unimatrix.public-knowledge-example.v1'||v.source!==source||!/^umx:1:package:sha256:[a-f0-9]{64}$/.test(v.package)||JSON.stringify(names.slice().sort())!==JSON.stringify([...filenames,'inventory.json'].sort())||!Array.isArray(v.assets)||JSON.stringify(v.assets.map(a=>a.name))!==JSON.stringify(filenames)||v.assets.some(a=>!Number.isSafeInteger(a.size)||a.size<0||a.size>16777216||!/^[a-f0-9]{64}$/.test(a.sha256)))throw Error('public disclosure allowlist');
 return v;
}
function command(args){const r=spawnSync('gh',args,{encoding:'utf8',maxBuffer:2*1024*1024,timeout:120000});if(r.status!==0)throw Error('GitHub operation failed: '+r.stderr);return r.stdout;}
async function main(){
 const source=process.env.GITHUB_SHA,repo=process.env.GITHUB_REPOSITORY;
 admitFinance({source,repo,ref:process.env.GITHUB_REF,actor:process.env.GITHUB_ACTOR_ID},JSON.parse(process.env.PROTECTED_RECEIPT),readFileSync('proofs/local-verification-manifest.json'));
 // Original protected receipt provenance is the inspecting owner's explicit assumption.
 const api=p=>JSON.parse(command(['api',p]));
 const runs=api(`repos/${repo}/actions/runs?head_sha=${source}&per_page=100`).workflow_runs;
 for(const name of ['Package integrity qualification','Portable verification conformance','Bounded parser fuzz qualification','Candidate Cargo inventory','Standalone release candidate','Checker capability research']){
  const r=runs.filter(r=>r.head_sha===source&&r.head_branch==='main'&&r.event==='push'&&r.name===name).sort((a,b)=>b.id-a.id)[0];if(!r||r.conclusion!=='success')throw Error('missing qualification '+name);
 }
 const checks=api(`repos/${repo}/commits/${source}/check-runs?per_page=100`).check_runs;
 for(const lang of ['actions','go','javascript-typescript','python','rust']){const c=checks.filter(c=>c.name===`Analyze (${lang})`).sort((a,b)=>b.id-a.id)[0];if(c?.conclusion!=='success')throw Error('missing security '+lang);}
 const dir='public-knowledge',names=readdirSync(dir),v=inventory(readFileSync(dir+'/inventory.json'),source,names);
 for(const name of names){const st=lstatSync(dir+'/'+name);if(!st.isFile()||st.nlink!==1||st.size>16777216)throw Error('unsafe public asset');}
 for(const a of v.assets){const b=readFileSync(dir+'/'+a.name);if(b.length!==a.size||hash(b)!==a.sha256)throw Error('asset changed');}
 for(const name of ['Finance.lean','allocation.allium','allocation.initial.json','README.md'])if(!readFileSync(dir+'/'+name).equals(readFileSync('knowledge/finance-allocation/'+name)))throw Error('public source changed');
 if(!readFileSync(dir+'/Ledger.lean').equals(readFileSync('examples/ledger/Extended.lean')))throw Error('parent source changed');
 if(v.package!=='umx:1:package:sha256:ff1fc9c9251842c5ee0f0c0cb65b9dba9bc11cb5fbd5826f836ab3ef9b61399e')throw Error('qualified package changed');
 if(!readFileSync(dir+'/LICENSE').equals(readFileSync('LICENSE'))||!readFileSync(dir+'/LEAN-LICENSE').equals(readFileSync('verification/checker-probe/LEAN-LICENSE')))throw Error('licence changed');
 if(JSON.parse(readFileSync(dir+'/request.json')).package!==v.package)throw Error('request subject mismatch');
 const tag='knowledge-finance-allocation-v0.1.0';
 if(api(`repos/${repo}/releases?per_page=100`).some(r=>r.tag_name===tag)||api(`repos/${repo}/git/matching-refs/tags/${tag}`).some(r=>r.ref==='refs/tags/'+tag))throw Error('immutable knowledge release exists');
 const notes=`Generic receipt allocation and budget arithmetic knowledge. Source: ${source}.\n\nExpected package: ${v.package}\n\nOriginal specifications/proofs MIT; exported Lean/Std definitions retain Apache-2.0 attribution. Native mathematical replay passed in this run: https://github.com/${repo}/actions/runs/${process.env.GITHUB_RUN_ID}. No application refinement, independent operator or private consumer evidence is claimed. Inspect the explicit assumptions and independently selected request identities before reuse. Toolchains are retained separately. This is a knowledge release, not a new software version. The public transport inventory is not a signed verifier attestation.\n`;
 writeFileSync('knowledge-notes.md',notes);
 command(['release','create',tag,'--repo',repo,'--target',source,'--title','Receipt allocation and budget arithmetic — reusable proof v0.1.0','--draft','--notes-file','knowledge-notes.md',...names.map(n=>dir+'/'+n)]);
 const created=api(`repos/${repo}/releases?per_page=100`).filter(r=>r.tag_name===tag);if(created.length!==1)throw Error('ambiguous draft');
 const release=api(`repos/${repo}/releases/${created[0].id}`);
 if(!release.draft||release.target_commitish!==source||release.assets.length!==names.length||release.assets.some(a=>!names.includes(a.name)||a.size!==readFileSync(dir+'/'+a.name).length||a.digest!=='sha256:'+hash(readFileSync(dir+'/'+a.name))))throw Error('uploaded draft mismatch');
 command(['release','edit',tag,'--repo',repo,'--draft=false','--latest=false']);
 console.log('UNIMATRIX_PUBLIC_FINANCE '+JSON.stringify({source,package:v.package,assets:names.length,url:`https://github.com/${repo}/releases/tag/${tag}`,scope:'generic public proof; no private application evidence'}));
}
if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href)await main();
