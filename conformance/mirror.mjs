// Real two-source pull preservation in an isolated loopback namespace; same operator.
import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import {statSync,unlinkSync} from 'node:fs';
import {createServer} from 'node:http';
import {spawn} from 'node:child_process';
import {mkdirSync,readFileSync,writeFileSync,renameSync,existsSync,chmodSync} from 'node:fs';
import {resolve,join} from 'node:path';
const binary=resolve('target/release/unimatrix'),root=resolve('evidence/selective-mirror');mkdirSync(root,{mode:0o700});
const original=readFileSync('conformance/retrieval.umxb'),id=readFileSync('conformance/retrieval.expected','utf8').trim(),cases=[];
async function cli(name,args,{exit=0,error}={}){const r=await new Promise((resolve,reject)=>{const c=spawn(binary,args,{stdio:['ignore','pipe','pipe']});let out='',err='';const timer=setTimeout(()=>c.kill('SIGKILL'),30000);c.stdout.on('data',b=>{out+=b;if(out.length>1048576)c.kill('SIGKILL')});c.stderr.on('data',b=>{err+=b;if(err.length>65536)c.kill('SIGKILL')});c.on('error',reject);c.on('close',exit=>{clearTimeout(timer);resolve({exit,out,err})})});writeFileSync(join(root,name+'.log'),r.out+'\n'+r.err);if(r.exit!==exit||error&&JSON.parse(r.err).error!==error)throw new Error(name+': '+r.exit+' '+r.err);cases.push({name,expected_result_observed:true,exit:r.exit});return r.out;}
const json=async(name,args,options)=>JSON.parse(await cli(name,args,options));
const forkFile=join(root,'fork.bundle');const fork=await json('fork',['fork','--offline',resolve('conformance/retrieval.umxb'),'--expect',id,'--name','mirror.fixture.fork','--output',forkFile]);const forkBytes=readFileSync(forkFile);
let unavailable=true,requests=0;
const start=async(get)=>{const s=createServer((req,res)=>{requests++;setTimeout(()=>{const b=get();if(b===null){res.writeHead(503);res.end();return;}res.setHeader('Content-Type','application/octet-stream');res.end(b)},50)});await new Promise(r=>s.listen(0,'127.0.0.1',r));return s;};
let firstBody=original;
const first=await start(()=>firstBody),second=await start(()=>unavailable?null:forkBytes);
const url=(s,packageId)=>`http://127.0.0.1:${s.address().port}/packages/${packageId}`;
const plan={items:[{package:id,url:url(first,id)},{package:fork.package,url:url(second,fork.package)}],schema:'unimatrix.mirror-subscription.v1'};
const planFile=join(root,'subscription.json');writeFileSync(planFile,JSON.stringify(plan));
const state=join(root,'state'),wrong=join(root,'wrong');
await cli('requires-explicit-loopback',['mirror','init',wrong,'--subscription',planFile],{exit:2,error:'invalid_retrieval_target'});if(existsSync(wrong)||requests)throw new Error('invalid plan had side effects');
await json('init',['mirror','init',state,'--subscription',planFile,'--allow-loopback-http']);
await cli('init-no-clobber',['mirror','init',state,'--subscription',planFile,'--allow-loopback-http'],{exit:4,error:'local_io'});
await cli('partial-sync',['mirror','sync',state],{exit:4,error:'retrieval_http_failure'});
const partial=await json('partial-status',['mirror','status',state]);
if(partial.items[0].storage!=='retained_revalidated'||partial.items[1].storage!=='missing'||partial.mathematical!=='not_evaluated')throw new Error('partial progress lost or overstated');
unavailable=false;const completed=await json('resume',['mirror','sync',state]);
if(completed.items.map(i=>i.preservation).join()!=='cached_revalidated,downloaded_integrity_checked')throw new Error('retry mislabeled');
const file=(space,p)=>join(state,space,`package-${p.split(':').at(-1)}`);
if(!readFileSync(file('packages',id)).equals(original)||!readFileSync(file('packages',fork.package)).equals(forkBytes))throw new Error('replication changed bytes');
const concurrent=join(root,'concurrent');await json('concurrent-init',['mirror','init',concurrent,'--subscription',planFile,'--allow-loopback-http']);
const race=()=>new Promise((resolve,reject)=>{const child=spawn(binary,['mirror','sync',concurrent],{stdio:['ignore','pipe','pipe']});let out='',err='';const timeout=setTimeout(()=>child.kill('SIGKILL'),30000);child.stdout.on('data',b=>out+=b);child.stderr.on('data',b=>err+=b);child.on('error',reject);child.on('close',exit=>{clearTimeout(timeout);resolve({exit,out,err})})});
const requestStart=requests,races=await Promise.all([race(),race()]);writeFileSync(join(root,'concurrent-sync.log'),JSON.stringify(races));
for(const r of races){if(r.exit!==0&&(r.exit!==2||JSON.parse(r.err).error!=='state_busy'))throw new Error('unexpected concurrent sync failure');}
if(requests-requestStart!==2||races.filter(r=>r.exit===0).flatMap(r=>JSON.parse(r.out).items).filter(i=>i.preservation==='downloaded_integrity_checked').length!==2)throw new Error('concurrent duplicate retrieval');
cases.push({name:'concurrent-sync-single-download-per-package',expected_result_observed:true});
// F45, seed 145. Build a valid package with a harmless executable as the proof.
// Only the locally authored positive control is run. Nothing read from a bundle
// is passed to a shell. This detects the marker side effect, not all execution.
{
  const dir=join(root,'f45'), marker=join(dir,'ran');
  mkdirSync(dir,{mode:0o700});
  const script=Buffer.from('#!/bin/sh\nprintf ran > evidence/selective-mirror/f45/ran\n');
  const source=join(dir,'fixture');
  writeFileSync(source,script,{mode:0o700,flag:'wx'});
  execFileSync(source,[],{timeout:3000});
  assert.equal(readFileSync(marker,'utf8'),'ran');
  unlinkSync(marker);

  // Use the existing compact fixture's canonical manifest and object contents.
  const manifest=JSON.parse(original.subarray(10,10+original.readUInt32BE(6)));
  manifest.proofs=[(await cli('f45-proof-id',['id','proof',source])).trim()];
  const env=manifest.environment;
  for(const ref of [env.configuration,env.dependencies,env.toolchain,manifest.policy,
                    ...manifest.specifications,...manifest.statements,...manifest.proofs]){
    const kind=ref.split(':')[2];
    writeFileSync(join(dir,kind+'-'+ref.split(':').at(-1)),kind==='proof'?script:kind,{flag:'wx'});
  }
  const input=join(dir,'manifest.json'), bundle=join(dir,'input.bundle');
  writeFileSync(input,JSON.stringify(manifest));
  const pkg=(await cli('f45-pack',['pack',input,dir,bundle])).trim();
  const bytes=readFileSync(bundle);
  assert(bytes.includes(script));
  const selection=join(dir,'subscription.json'), local=join(dir,'local');
  firstBody=bytes;
  writeFileSync(selection,JSON.stringify({schema:plan.schema,items:[{package:pkg,url:url(first,pkg)}]}));
  await json('f45-init',['mirror','init',local,'--subscription',selection,'--allow-loopback-http']);
  const r=await json('f45-import',['mirror','sync',local]);
  assert.equal(r.items[0].preservation,'downloaded_integrity_checked');
  assert.equal(r.mathematical,'not_evaluated');
  assert.equal(r.execution,'not_performed');
  const retained=join(local,'packages','package-'+pkg.split(':').at(-1));
  assert.equal(statSync(retained).mode & 0o111,0);
  assert.deepEqual(readFileSync(retained),bytes);
  const restored=join(dir,'restored.bundle');
  await json('f45-export',['mirror','export',local,pkg,'--output',restored]);
  assert.deepEqual(readFileSync(restored),bytes);
  const result=await json('f45-verify',['verify','--offline',restored,'--expect',pkg]);
  assert.equal(result.results.mathematical,'not_evaluated');
  const changed=Buffer.from(bytes);
  changed[bytes.indexOf(script)+2]^=1;
  writeFileSync(retained,changed);
  await cli('f45-altered-proof',['mirror','status',local],{exit:2,error:'object_digest_mismatch'});
  assert.equal(existsSync(marker),false);
  cases.push({name:'f45-marker-control-and-inert-import',expected_result_observed:true});
}
await Promise.all([first,second].map(s=>new Promise(r=>{s.closeAllConnections();s.close(r)})));
const before=requests,cached=await json('offline-cached-sync',['mirror','sync',state]);
if(requests!==before||cached.items.some(i=>i.preservation!=='cached_revalidated'))throw new Error('cached result reported retrieval');
renameSync(file('packages',fork.package),file('staging',fork.package));
if((await json('recover-staging',['mirror','sync',state])).items[1].preservation!=='recovered_staging')throw new Error('staging not recovered');
const output=join(root,'export.bundle');await json('offline-export',['mirror','export',state,fork.package,'--output',output]);
await json('offline-verify',['verify','--offline',output,'--expect',fork.package]);
const lineage=await json('preserved-lineage',['lineage','--offline',output,'--expect',fork.package]);if(lineage.nodes.length!==2)throw new Error('dependency closure lost');
await cli('export-no-clobber',['mirror','export',state,fork.package,'--output',output],{exit:4,error:'local_io'});
await cli('unselected-export',['mirror','export',state,'umx:1:package:sha256:'+'b'.repeat(64),'--output',join(root,'unknown')],{exit:2,error:'package_not_subscribed'});
const good=readFileSync(file('packages',fork.package)),bad=Buffer.from(good);bad[bad.length-1]^=1;writeFileSync(file('packages',fork.package),bad);
await cli('changed-retained-bytes',['mirror','status',state],{exit:2});writeFileSync(file('packages',fork.package),good);
writeFileSync(join(state,'staging','unexpected'),Buffer.from('failed evidence'),{mode:0o600});
await cli('unexpected-staging',['mirror','sync',state],{exit:2,error:'unexpected_mirror_entry'});
const partialStage=join(root,'partial-stage');await json('partial-stage-init',['mirror','init',partialStage,'--subscription',planFile,'--allow-loopback-http']);const partialPath=join(partialStage,'staging',`package-${id.split(':').at(-1)}`);writeFileSync(partialPath,Buffer.from('partial'),{mode:0o600});await cli('partial-stage-rejected',['mirror','sync',partialStage],{exit:2});if(readFileSync(partialPath,'utf8')!=='partial')throw new Error('failed staging removed');
const duplicate=join(root,'duplicate.json');writeFileSync(duplicate,JSON.stringify({...plan,items:[plan.items[0],plan.items[0]]}));
await cli('duplicate-selection',['mirror','init',join(root,'duplicate'),'--subscription',duplicate,'--allow-loopback-http'],{exit:2,error:'duplicate_mirror_package'});
const oversized=join(root,'oversized.json');writeFileSync(oversized,JSON.stringify({...plan,items:Array.from({length:17},(_,i)=>({package:'umx:1:package:sha256:'+i.toString(16).padStart(64,'0'),url:plan.items[0].url}))}));
await cli('selection-limit',['mirror','init',join(root,'oversized'),'--subscription',oversized,'--allow-loopback-http'],{exit:2,error:'invalid_mirror_subscription'});
chmodSync(join(state,'config.json'),0o644);await cli('private-config-required',['mirror','status',state],{exit:2,error:'unsafe_state_permissions'});
const result={source:process.env.GITHUB_SHA,cases,requests,sources:2,independent_operators:0,scope:'selected pull preservation from two loopback sources and offline retained dependency closure; not full federation or public redistribution'};
writeFileSync(join(root,'result.json'),JSON.stringify(result,null,2));console.log('UNIMATRIX_MIRROR '+JSON.stringify(result));
