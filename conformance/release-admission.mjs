// Offline controls for promotion admission; fixtures do not represent a real proof run.
import {mkdtempSync,mkdirSync,writeFileSync,readFileSync,copyFileSync,rmSync} from 'node:fs';
import {join,resolve} from 'node:path';
import {tmpdir} from 'node:os';
import {createHash,createPrivateKey,createPublicKey,sign} from 'node:crypto';
import {spawnSync} from 'node:child_process';
const script=resolve('verification/release/promote.mjs'),manifest=readFileSync('proofs/local-verification-manifest.json'),source='a'.repeat(40),repo='abakuc/unimatrix',cases=[];
const names=['Package integrity qualification','Portable verification conformance','Bounded parser fuzz qualification','Checker capability research','Candidate Cargo inventory'];
const proof={prepare_step_outcome:'success',gate_step_outcome:'success',model_error:null,candidate:source,model_result_status:'checked',model_count:JSON.parse(manifest).length,control:'3533050712600c98f84e9f1be6799d3fdf6cfc61',evaluator:'f01cced84a206cb1085411bfb3b7c5b16690be53',receipt:{evaluator_sha256:'sha256:01052514a188b5915c64f06ef776d47fcd68217c8c3ae872bdf9999ff2f8f126',status:'checked',cleanup:'confirmed',source_commits:{unimatrix:source},required_manifest_sha256:'sha256:c45cf5644c9c81d3dc93d962c001887b03a7ccbd3b65bfea02c96ea63a6684f7',manifest_sha256:'sha256:'+createHash('sha256').update(manifest).digest('hex')}};
const fixture={run:{head_sha:source,conclusion:'success',event:'push',head_branch:'main',path:'.github/workflows/release-candidate.yml',id:1,run_attempt:1},runs:{workflow_runs:names.map((name,i)=>({name,id:i+10,event:'push',head_sha:source,head_branch:'main',conclusion:'success',html_url:'https://example.invalid/test-only'}))},checks:{check_runs:['actions','go','javascript-typescript','python','rust'].map((n,i)=>({id:i+100,name:`Analyze (${n})`,conclusion:'success'}))},artifacts:{artifacts:[{id:2,name:`release-candidate-${source}-1`,expired:false,digest:'sha256:'+'b'.repeat(64),size_in_bytes:100}]}};
fixture.consumer_run={id:77,run_attempt:1,head_sha:source,head_branch:'main',event:'workflow_dispatch',conclusion:'success',path:'.github/workflows/public-release.yml',html_url:'https://example.invalid/consumer'};
fixture.consumer_jobs={jobs:[{id:88,name:'consumer',conclusion:'success',steps:[{name:'Authenticate release then reproduce both proofs offline',conclusion:'success'}]}]};
fixture.consumer_receipt={source,coordinator_source:source,run:'77',attempt:'1',version:'0.1.0-rc.1',download_credentials:'none',replay_network:'none',assets:[{name:'fixture',role:'metadata',sha256:'sha256:'+'a'.repeat(64),size:1}],reports:['original','fork'].map((name,i)=>({name,execution_id:'execution-'+i,mathematical:'passed',implementation:'not_evaluated',cleanup:'confirmed',cached:false}))};
function test(name,mutate,expected){const root=mkdtempSync(join(tmpdir(),'release-admission-'));try{
 mkdirSync(join(root,'proofs'));writeFileSync(join(root,'proofs/local-verification-manifest.json'),manifest);
 const f=structuredClone(fixture),p=structuredClone(proof),env={...process.env,GITHUB_SHA:source,GITHUB_REPOSITORY:repo,GITHUB_REF:'refs/heads/main',GITHUB_ACTOR_ID:'85080',CANDIDATE_RUN:'1',RELEASE_VERSION:'0.1.0-alpha.1'};mutate(f,p,env);env.PROTECTED_RECEIPT=JSON.stringify(p);env.PATH=root+':'+process.env.PATH;env.FIXTURE=join(root,'fixture.json');writeFileSync(env.FIXTURE,JSON.stringify(f));
 writeFileSync(join(root,'gh'),`#!/usr/bin/env python3\nimport json,os,sys\nf=json.load(open(os.environ['FIXTURE']))\np=sys.argv[2]\nif p.endswith('/jobs/88/logs'):\n if f.get('logs')=='ansi':\n  if '--allow-escape-sequences' not in sys.argv: sys.exit(1)\n  print('2026-12-13T00:00:00Z '+chr(27)+'[32mtool diagnostic'+chr(27)+'[0m')\n line='2026-12-13T00:00:00Z UNIMATRIX_PUBLIC_REPLAY '+json.dumps(f['consumer_receipt'])\n print('missing' if f.get('logs')=='missing' else line+'\\n'+line if f.get('logs')=='duplicate' else line)\nelse:\n k='consumer_jobs' if '/runs/77/jobs?' in p else 'consumer_run' if p.endswith('/runs/77') else 'checks' if '/check-runs?' in p else 'artifacts' if p.endswith('/artifacts') else 'runs' if '/actions/runs?' in p else 'run'\n print(json.dumps(f[k]))\n`,{mode:0o700});
 const testedScript=f.remove_log_transport_option?join(root,'promote.mjs'):script;
 if(f.remove_log_transport_option)writeFileSync(testedScript,readFileSync(script,'utf8').replace(",'--allow-escape-sequences'",''));
 const r=spawnSync('node',[testedScript,'admit'],{cwd:root,env,encoding:'utf8',timeout:10000});if(r.status!==expected)throw new Error(name+': '+r.stderr);cases.push({name,matched:true});
 }finally{rmSync(root,{recursive:true,force:true});}}
test('owner-exact-packet',()=>{},0);
test('unapproved-actor',(f,p,e)=>e.GITHUB_ACTOR_ID='1',1);
test('unapproved-branch',(f,p,e)=>e.GITHUB_REF='refs/heads/feature',1);
test('wrong-source',f=>f.run.head_sha='b'.repeat(40),1);
test('failed-build',f=>f.run.conclusion='failure',1);
test('wrong-workflow',f=>f.run.path='.github/workflows/other.yml',1);
test('missing-qualification',f=>f.runs.workflow_runs.pop(),1);
test('newer-failed-qualification',f=>f.runs.workflow_runs.push({...f.runs.workflow_runs[0],id:999,conclusion:'failure'}),1);
test('failed-security',f=>f.checks.check_runs[0].conclusion='failure',1);
test('failed-protected-step',(f,p)=>p.gate_step_outcome='failure',1);
test('wrong-qualified-source',f=>f.runs.workflow_runs[0].head_sha='b'.repeat(40),1);
test('previous-controller-requires-requalification',(f,p)=>p.control='e547f3628bf43893b7fde6fa23aa50ec70242f6a',1);
test('superseded-assurance-controller',(f,p)=>p.control='5c5ffd1cf5bbf02978bd988872d3450ee4c03249',1);
test('superseded-RC1-controller',(f,p)=>p.control='114e14e190b6b3b0299cb6f07f59c841ce495d35',1);
test('superseded-log-repair-controller',(f,p)=>p.control='33b566f6a2fc71bca653401a828f53aa920e415a',1);
test('unreviewed-controller',(f,p)=>p.control='f'.repeat(40),1);
test('failed-proof',(f,p)=>p.receipt.status='failed',1);
test('missing-cleanup',(f,p)=>p.receipt.cleanup='unknown',1);
test('wrong-proof-source',(f,p)=>p.candidate='b'.repeat(40),1);
test('wrong-manifest',(f,p)=>p.receipt.manifest_sha256='sha256:'+'b'.repeat(64),1);
test('dropped-model',(f,p)=>p.model_count--,1);
test('expired-artifact',f=>f.artifacts.artifacts[0].expired=true,1);
test('ambiguous-artifact',f=>f.artifacts.artifacts.push({...f.artifacts.artifacts[0]}),1);
test('oversized-artifact',f=>f.artifacts.artifacts[0].size_in_bytes=268435457,1);

test('RC-exact-qualified-packet',(f,p,e)=>e.RELEASE_VERSION='0.1.0-rc.1',0);
for(const version of ['1.0.0','0.2.0','0.1.0-rc.0','0.1.0-rc.01','0.1.0-beta.1','0.1.0+build','0.1.0-rc.1junk'])test('reject-channel-'+version,(f,p,e)=>e.RELEASE_VERSION=version,1);
function finalTest(name,mutate,expected=1){test(name,(f,p,e)=>{e.RELEASE_VERSION='0.1.0';e.RC_CONSUMER_RUN='77';mutate(f,e);},expected);}
finalTest('final-with-bound-fresh-RC',()=>{},0);
finalTest('final-reads-original-log-with-terminal-formatting',f=>f.logs='ansi',0);
finalTest('removed-log-transport-option-fails-closed',f=>{f.logs='ansi';f.remove_log_transport_option=true;});
finalTest('final-missing-RC',(f,e)=>delete e.RC_CONSUMER_RUN);
finalTest('final-failed-consumer',f=>f.consumer_run.conclusion='failure');
finalTest('final-wrong-source',f=>f.consumer_run.head_sha='b'.repeat(40));
finalTest('final-wrong-workflow',f=>f.consumer_run.path='.github/workflows/other.yml');
finalTest('final-wrong-branch',f=>f.consumer_run.head_branch='feature');
finalTest('final-failed-step',f=>f.consumer_jobs.jobs[0].steps[0].conclusion='failure');
finalTest('final-alpha-is-not-RC',f=>f.consumer_receipt.version='0.1.0-alpha.4');
finalTest('final-wrong-report-source',f=>f.consumer_receipt.source='b'.repeat(40));
finalTest('final-wrong-coordinator',f=>f.consumer_receipt.coordinator_source='b'.repeat(40));
finalTest('final-wrong-attempt',f=>f.consumer_receipt.attempt='2');
finalTest('final-wrong-run',f=>f.consumer_receipt.run='78');
finalTest('final-cached-result',f=>f.consumer_receipt.reports[0].cached=true);
finalTest('final-incomplete-cleanup',f=>f.consumer_receipt.reports[0].cleanup='unknown');
finalTest('final-not-reproduced',f=>f.consumer_receipt.reports[0].mathematical='not_evaluated');
finalTest('final-reused-execution',f=>f.consumer_receipt.reports[1].execution_id=f.consumer_receipt.reports[0].execution_id);
finalTest('final-missing-assets',f=>f.consumer_receipt.assets=[]);
finalTest('final-missing-receipt',f=>f.logs='missing');
finalTest('final-ambiguous-receipt',f=>f.logs='duplicate');

// Exercise the actual signing and draft-to-public sequence with a public test key
// and a network-disabled fake GitHub API. No real publication occurs in this rig.
for(const testVersion of ['0.1.0-alpha.1','0.1.0-rc.1','0.1.0']){
const isFinal=testVersion==='0.1.0';
const root=mkdtempSync(join(tmpdir(),'release-publish-controls-'));
try {
 const assets=join(root,'promotion/extracted/release-candidate/assets'),candidate=join(root,'promotion/extracted/release-candidate');mkdirSync(assets,{recursive:true});mkdirSync(join(root,'verification/release'),{recursive:true});
 copyFileSync('verification/release/verify.mjs',join(root,'verification/release/verify.mjs'));
 const seed=Buffer.alloc(32,73),key=createPrivateKey({key:Buffer.concat([Buffer.from('302e020100300506032b657004220420','hex'),seed]),format:'der',type:'pkcs8'}),pub=createPublicKey(key).export({format:'der',type:'spki'}).subarray(-32),digest=b=>'sha256:'+createHash('sha256').update(b).digest('hex');
 writeFileSync(join(root,'verification/release/production-key.hex'),pub.toString('hex'));
 const bytes=Buffer.from('public fixture');writeFileSync(join(assets,'fixture'),bytes);
 const payload=Buffer.from(JSON.stringify({assets:[{name:'fixture',role:'metadata',sha256:digest(bytes),size:bytes.length}],schema:'unimatrix.release.v1',source,version:'0.1.0-candidate'})),type='application/vnd.unimatrix.release.v1+json';
 writeFileSync(join(candidate,'manifest.json'),payload);writeFileSync(join(candidate,'TEST-ONLY-public-key'),pub);writeFileSync(join(candidate,'TEST-ONLY-envelope.json'),JSON.stringify({payload:payload.toString('base64'),payloadType:type,signatures:[{sig:sign(null,Buffer.concat([Buffer.from(`DSSEv1 ${type.length} ${type} ${payload.length} `),payload]),key).toString('base64')}]}));
 writeFileSync(join(root,'promotion/admission.json'),JSON.stringify({source,version:testVersion,rc_consumer:isFinal?{receipt:{assets:JSON.parse(payload).assets}}:null,scope:'simulated test admission only'}));
 const env={...process.env,GITHUB_SHA:source,GITHUB_REPOSITORY:repo,GITHUB_REF:'refs/heads/main',GITHUB_ACTOR_ID:'85080',RELEASE_VERSION:testVersion,RELEASE_SEED:seed.toString('hex')};
 if(isFinal){const good=readFileSync(join(root,'promotion/admission.json'));const bad=JSON.parse(good);bad.rc_consumer.receipt.assets[0].sha256='sha256:'+'0'.repeat(64);writeFileSync(join(root,'promotion/admission.json'),JSON.stringify(bad));const rejected=spawnSync('node',[script,'sign'],{cwd:root,env,encoding:'utf8',timeout:10000});if(rejected.status!==1||!rejected.stderr.includes('final assets differ'))throw Error('changed RC payload signed');writeFileSync(join(root,'promotion/admission.json'),good);cases.push({name:'final-rejects-changed-RC-assets',matched:true});}
 const signed=spawnSync('node',[script,'sign'],{cwd:root,env,encoding:'utf8',timeout:10000});if(signed.status!==0)throw new Error(signed.stderr);cases.push({name:'actual-promotion-signing-'+testVersion,matched:true});delete env.RELEASE_SEED;
 const paths=['promotion/extracted/release-candidate/assets/fixture','promotion/extracted/release-candidate/assets/qualification.json','promotion/release.json','promotion/release.dsse.json','promotion/release-public-key'];
 const listing=paths.map(p=>{const b=readFileSync(join(root,p));return {name:p.split('/').pop(),size:b.length,digest:digest(b)};});
 env.PATH=root+':'+process.env.PATH;env.FIXTURE=join(root,'api.json');env.CALLS=join(root,'calls.jsonl');
 writeFileSync(join(root,'gh'),`#!/usr/bin/env python3\nimport json,os,sys\nwith open(os.environ['CALLS'],'a') as out: out.write(json.dumps(sys.argv[1:])+'\\n')\nif sys.argv[1]=='api':\n p=sys.argv[2]\n f=json.load(open(os.environ['FIXTURE']))\n if '/releases/tags/' in p: sys.exit(1)\n if p.endswith('/releases/42'): print(json.dumps(f))\n elif '/releases?' in p: print(json.dumps([f] if any(json.loads(l)[:2]==['release','create'] for l in open(os.environ['CALLS'])) else []))\n else: print('[]')\n`,{mode:0o700});
 for(const fault of ['digest','source','tag','draft','prerelease',null]){
  const corrupt=fault!==null;
  const uploaded=structuredClone(listing);if(fault==='digest')uploaded[0].digest='sha256:'+'0'.repeat(64);
  const response={id:42,tag_name:'v'+testVersion,target_commitish:source,draft:true,prerelease:!isFinal,assets:uploaded,html_url:'https://example.invalid/test-only'};
  if(fault==='source')response.target_commitish='b'.repeat(40);
  if(fault==='tag')response.tag_name='v0.1.0-alpha.2';
  if(fault==='draft')response.draft=false;
  if(fault==='prerelease')response.prerelease=isFinal;
  writeFileSync(env.FIXTURE,JSON.stringify(response));writeFileSync(env.CALLS,'');
  const r=spawnSync('node',[script,'publish'],{cwd:root,env,encoding:'utf8',timeout:10000});if(r.status!==(corrupt?1:0))throw new Error(r.stderr);
  const calls=readFileSync(env.CALLS,'utf8').trim().split('\n').map(JSON.parse),published=calls.some(c=>c[0]==='release'&&c[1]==='edit'&&c.includes('--draft=false'));
  const create=calls.find(c=>c[0]==='release'&&c[1]==='create');if(!create||create.includes('--prerelease')===isFinal)throw Error('wrong release channel flag');
  if(published===corrupt)throw new Error('draft publication gate bypassed');cases.push({name:corrupt?'mismatched-'+fault+'-keeps-draft':'verified-upload-publishes-through-id-when-tag-lookup-unavailable',matched:true});
 }
}finally{rmSync(root,{recursive:true,force:true});}
}
mkdirSync('evidence',{recursive:true});const result={source:process.env.GITHUB_SHA,cases,scope:'simulated owner packet admission controls; not protected proof or production publication'};writeFileSync('evidence/release-admission.json',JSON.stringify(result,null,2)+'\n');console.log('UNIMATRIX_RELEASE_ADMISSION_CONTROLS '+JSON.stringify(result));
