// Owner-dispatched, exact-source promotion. Never execute downloaded candidate assets.
import {readFileSync,writeFileSync,readdirSync,statSync,mkdirSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {createHash,createPrivateKey,createPublicKey,sign} from 'node:crypto';
const source=process.env.GITHUB_SHA,repo=process.env.GITHUB_REPOSITORY,mode=process.argv[2];
const sha=b=>createHash('sha256').update(b).digest('hex');
function command(bin,args){const r=spawnSync(bin,args,{encoding:'utf8',maxBuffer:4*1024*1024,timeout:120000});if(r.status!==0)throw new Error(`${bin} failed (${r.status}): ${r.stderr}`);return r.stdout;}
const api=path=>JSON.parse(command('gh',['api',path]));
if(repo!=='abakuc/unimatrix'||process.env.GITHUB_REF!=='refs/heads/main'||process.env.GITHUB_ACTOR_ID!=='85080'||!/^[a-f0-9]{40}$/.test(source))throw new Error('unapproved promotion context');
if(mode==='admit'){
 const id=process.env.CANDIDATE_RUN;if(!/^[1-9][0-9]*$/.test(id))throw new Error('run id');
 const run=api(`repos/${repo}/actions/runs/${id}`);
 if(run.head_sha!==source||run.conclusion!=='success'||run.event!=='push'||run.head_branch!=='main'||run.path!=='.github/workflows/release-candidate.yml')throw new Error('candidate run binding');
 const runs=api(`repos/${repo}/actions/runs?head_sha=${source}&per_page=100`).workflow_runs;
 const required=['Package integrity qualification','Portable verification conformance','Bounded parser fuzz qualification','Checker capability research','Candidate Cargo inventory'];
 const evidence=required.map(name=>{const matches=runs.filter(r=>r.name===name&&r.event==='push'&&r.head_sha===source&&r.head_branch==='main').sort((a,b)=>b.id-a.id);if(!matches.length||matches[0].conclusion!=='success')throw new Error('missing successful exact-source '+name);return {name,id:matches[0].id,url:matches[0].html_url};});
 const checks=api(`repos/${repo}/commits/${source}/check-runs?per_page=100`).check_runs;
 for(const name of ['Analyze (actions)','Analyze (go)','Analyze (javascript-typescript)','Analyze (python)','Analyze (rust)']){const c=checks.filter(c=>c.name===name).sort((a,b)=>b.id-a.id)[0];if(!c||c.conclusion!=='success')throw new Error('missing security check '+name);}
 const proof=JSON.parse(process.env.PROTECTED_RECEIPT);
 if(proof.prepare_step_outcome!=='success'||proof.gate_step_outcome!=='success'||proof.model_error!==null||proof.receipt?.evaluator_sha256!=='sha256:01052514a188b5915c64f06ef776d47fcd68217c8c3ae872bdf9999ff2f8f126'||proof.candidate!==source||proof.model_result_status!=='checked'||proof.receipt?.status!=='checked'||proof.receipt?.cleanup!=='confirmed'||proof.receipt?.source_commits?.unimatrix!==source||proof.receipt?.required_manifest_sha256!=='sha256:c45cf5644c9c81d3dc93d962c001887b03a7ccbd3b65bfea02c96ea63a6684f7'||proof.control!=='114e14e190b6b3b0299cb6f07f59c841ce495d35'||proof.evaluator!=='f01cced84a206cb1085411bfb3b7c5b16690be53'||proof.receipt.manifest_sha256!=='sha256:'+sha(readFileSync('proofs/local-verification-manifest.json'))||proof.model_count!==JSON.parse(readFileSync('proofs/local-verification-manifest.json')).length||proof.model_count<16)throw new Error('protected receipt binding');
 // The authenticated owner has inspected the original private-controller receipt.
 // This workflow cannot independently fetch that private evidence with its token.
 const artifacts=api(`repos/${repo}/actions/runs/${id}/artifacts`).artifacts.filter(a=>a.name===`release-candidate-${source}-${run.run_attempt}`&&!a.expired);
 if(artifacts.length!==1||!/^sha256:[a-f0-9]{64}$/.test(artifacts[0].digest)||artifacts[0].size_in_bytes>268435456)throw new Error('candidate artifact');
 mkdirSync('promotion',{recursive:true});
 writeFileSync('promotion/admission.json',JSON.stringify({source,candidate_run:run.id,artifact:artifacts[0],evidence,protected_receipt:proof,receipt_authentication:'owner-supplied after original protected receipt inspection; not independently fetched by this workflow',actor_id:process.env.GITHUB_ACTOR_ID,review:'owner-authorised bootstrap self-review'},null,2));
 console.log('UNIMATRIX_PROMOTION_ADMISSION '+JSON.stringify({source,artifact:artifacts[0].id,sha256:artifacts[0].digest}));
}else if(mode==='sign'){
 const admission=JSON.parse(readFileSync('promotion/admission.json')),dir='promotion/extracted/release-candidate';
 if(admission.source!==source)throw new Error('admission changed');
 command('node',['verification/release/verify.mjs',dir+'/TEST-ONLY-envelope.json',dir+'/TEST-ONLY-public-key',source,'0.1.0-candidate',dir+'/assets']);
 const manifest=JSON.parse(readFileSync(dir+'/manifest.json'));if(manifest.source!==source)throw new Error('manifest source');
 const version=process.env.RELEASE_VERSION;if(!/^0\.1\.0-alpha\.[1-9][0-9]*$/.test(version))throw new Error('unsupported release version');
 const evidence=Buffer.from(JSON.stringify(admission,null,2));writeFileSync(dir+'/assets/qualification.json',evidence);manifest.assets.push({name:'qualification.json',role:'metadata',sha256:'sha256:'+sha(evidence),size:evidence.length});manifest.assets.sort((a,b)=>a.name<b.name?-1:1);manifest.version=version;
 const payload=Buffer.from(JSON.stringify(manifest)),type='application/vnd.unimatrix.release.v1+json';
 const secret=process.env.RELEASE_SEED;delete process.env.RELEASE_SEED;if(!/^[a-f0-9]{64}$/.test(secret))throw new Error('missing signing identity');
 const seed=Buffer.from(secret,'hex'),privateKey=createPrivateKey({key:Buffer.concat([Buffer.from('302e020100300506032b657004220420','hex'),seed]),format:'der',type:'pkcs8'});seed.fill(0);
 const publicKey=createPublicKey(privateKey).export({format:'der',type:'spki'}).subarray(-32);
 const expected=readFileSync('verification/release/production-key.hex','utf8').trim();if(publicKey.toString('hex')!==expected)throw new Error('release key mismatch');
 const signature=sign(null,Buffer.concat([Buffer.from(`DSSEv1 ${type.length} ${type} ${payload.length} `),payload]),privateKey);
 writeFileSync('promotion/release.json',payload);writeFileSync('promotion/release.dsse.json',JSON.stringify({payload:payload.toString('base64'),payloadType:type,signatures:[{sig:signature.toString('base64')}]}));writeFileSync('promotion/release-public-key',publicKey);
 command('node',['verification/release/verify.mjs','promotion/release.dsse.json','promotion/release-public-key',source,version,dir+'/assets']);
 console.log('UNIMATRIX_SIGNED_RELEASE '+JSON.stringify({source,version,inventory_sha256:sha(payload),public_key_sha256:sha(publicKey),scope:'release file authenticity; no mathematical or independent operator claim'}));
}else if(mode==='publish'){
 const version=process.env.RELEASE_VERSION,tag='v'+version,dir='promotion/extracted/release-candidate/assets';
 if(!/^0\.1\.0-alpha\.[1-9][0-9]*$/.test(version))throw new Error('version');
 const list=api(`repos/${repo}/releases?per_page=100`);if(list.some(r=>r.tag_name===tag))throw new Error('release already exists; inspect before retry');
 const refs=api(`repos/${repo}/git/matching-refs/tags/${tag}`);if(refs.some(r=>r.ref==='refs/tags/'+tag))throw new Error('tag already exists');
 const notes=`Experimental standalone Unimatrix prerelease. Source: ${source}.\n\nIncludes Linux x86-64 CLI, standalone registry, browser cryptographic verifier and portable generic ledger proof packages. Verify the signed inventory using an independently obtained verifier and public key. Full Lean replay requires separately retained approved tools and host supervision. No hosted public registry, hosted proof execution, federation, enterprise isolation or full release-readiness claim.\n\nQualification and limitations are in qualification.json and the source documentation. Signatures establish asset authenticity, not mathematical correctness. Owner-authorised bootstrap self-review; no independent operator claimed.\n`;
 writeFileSync('promotion/notes.md',notes);
 const files=[...readdirSync(dir).map(n=>dir+'/'+n),'promotion/release.json','promotion/release.dsse.json','promotion/release-public-key'];
 command('gh',['release','create',tag,'--repo',repo,'--target',source,'--title',`Unimatrix ${version} — experimental local verification`,'--draft','--prerelease','--notes-file','promotion/notes.md',...files]);
 const created=api(`repos/${repo}/releases?per_page=100`).filter(r=>r.tag_name===tag);
 if(created.length!==1||!Number.isSafeInteger(created[0].id))throw new Error('ambiguous created draft');
 const release=api(`repos/${repo}/releases/${created[0].id}`);
 if(release.tag_name!==tag||release.target_commitish!==source||release.draft!==true||release.prerelease!==true)throw new Error('created draft binding');
 const expected=new Map(files.map(p=>[p.split('/').pop(),{size:statSync(p).size,digest:'sha256:'+sha(readFileSync(p))}]));
 if(release.assets.length!==expected.size||release.assets.some(a=>!expected.has(a.name)||a.size!==expected.get(a.name).size||a.digest!==expected.get(a.name).digest))throw new Error('uploaded assets differ; draft retained');
 command('gh',['release','edit',tag,'--repo',repo,'--draft=false']);
 console.log('UNIMATRIX_PUBLISHED_RELEASE '+JSON.stringify({source,version,url:release.html_url,assets:release.assets.map(a=>({name:a.name,digest:a.digest,size:a.size})),scope:'experimental prerelease; no network deployment'}));
}else throw new Error('mode');
