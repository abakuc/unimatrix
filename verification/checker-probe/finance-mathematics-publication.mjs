// Finance mathematics publication reuses the existing exact-source authority gate.
import {readFileSync,readdirSync,lstatSync,writeFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {pathToFileURL} from 'node:url';
import {inventory,admitFinance} from './finance-publication.mjs';
const hash=b=>createHash('sha256').update(b).digest('hex');
export function mathematicsPackage(family,packageId){
 const frozen=JSON.parse(readFileSync('knowledge/finance-mathematics/packages.json'));
 if(!['proportional','invoice','commission'].includes(family)||packageId!==frozen.packages[family])throw Error('qualified mathematics package changed');
 return 'knowledge-finance-'+family+'-v0.1.0';
}
function command(args){const r=spawnSync('gh',args,{encoding:'utf8',maxBuffer:2*1024*1024,timeout:120000});if(r.status!==0)throw Error('GitHub operation failed: '+r.stderr);return r.stdout;}
async function main(){
 const family=process.argv[2];
 if(process.argv.length!==3)throw Error("explicit mathematics family required");
 mathematicsPackage(family,JSON.parse(readFileSync("knowledge/finance-mathematics/packages.json")).packages[family]);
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
 const dir='public-mathematics/finance-'+family+'-candidate',names=readdirSync(dir),v=inventory(readFileSync(dir+'/inventory.json'),source,names);
 for(const name of names){const st=lstatSync(dir+'/'+name);if(!st.isFile()||st.nlink!==1||st.size>16777216)throw Error('unsafe public asset');}
 for(const a of v.assets){const b=readFileSync(dir+'/'+a.name);if(b.length!==a.size||hash(b)!==a.sha256)throw Error('asset changed');}
 for(const [name,sourceName] of Object.entries({'Finance.lean':'Finance.lean','allocation.allium':'arithmetic.allium','allocation.initial.json':'arithmetic.initial.json','README.md':'README.md'}))if(!readFileSync(dir+'/'+name).equals(readFileSync('knowledge/finance-mathematics/'+sourceName)))throw Error('public source changed');
 if(!readFileSync(dir+'/Ledger.lean').equals(readFileSync('examples/ledger/Extended.lean')))throw Error('parent source changed');
 mathematicsPackage(family,v.package);
 if(!readFileSync(dir+'/LICENSE').equals(readFileSync('LICENSE'))||!readFileSync(dir+'/LEAN-LICENSE').equals(readFileSync('verification/checker-probe/LEAN-LICENSE')))throw Error('licence changed');
 if(JSON.parse(readFileSync(dir+'/request.json')).package!==v.package)throw Error('request subject mismatch');
 const tag=mathematicsPackage(family,v.package);
 if(api(`repos/${repo}/releases?per_page=100`).some(r=>r.tag_name===tag)||api(`repos/${repo}/git/matching-refs/tags/${tag}`).some(r=>r.ref==='refs/tags/'+tag))throw Error('immutable knowledge release exists');
 const notes=`Generic ${family} arithmetic knowledge. Source: ${source}.\n\nExpected package: ${v.package}\n\nOriginal specifications/proofs MIT; exported Lean/Std definitions retain Apache-2.0 attribution. Native mathematical replay passed in this run: https://github.com/${repo}/actions/runs/${process.env.GITHUB_RUN_ID}. No application refinement, independent operator or private consumer evidence is claimed. Inspect the explicit assumptions and independently selected request identities before reuse. Toolchains are retained separately. This is a knowledge release, not a new software version. The public transport inventory is not a signed verifier attestation.\n`;
 writeFileSync('knowledge-notes.md',notes);
 command(['release','create',tag,'--repo',repo,'--target',source,'--title',family+' arithmetic — reusable proof v0.1.0','--draft','--notes-file','knowledge-notes.md',...names.map(n=>dir+'/'+n)]);
 const created=api(`repos/${repo}/releases?per_page=100`).filter(r=>r.tag_name===tag);if(created.length!==1)throw Error('ambiguous draft');
 const release=api(`repos/${repo}/releases/${created[0].id}`);
 if(!release.draft||release.target_commitish!==source||release.assets.length!==names.length||release.assets.some(a=>!names.includes(a.name)||a.size!==readFileSync(dir+'/'+a.name).length||a.digest!=='sha256:'+hash(readFileSync(dir+'/'+a.name))))throw Error('uploaded draft mismatch');
 command(['release','edit',tag,'--repo',repo,'--draft=false','--latest=false']);
 console.log('UNIMATRIX_PUBLIC_FINANCE '+JSON.stringify({source,package:v.package,assets:names.length,url:`https://github.com/${repo}/releases/tag/${tag}`,scope:'generic public proof; no private application evidence'}));
}
if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href)await main();
