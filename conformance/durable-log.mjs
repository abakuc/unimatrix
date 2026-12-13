// Private persistent-log qualification. Executed on the remote runner without networking.
import {spawnSync,spawn} from 'node:child_process';
import {mkdirSync,readFileSync,writeFileSync,copyFileSync,existsSync,chmodSync} from 'node:fs';
import {resolve,join} from 'node:path';
if(!process.env.GITHUB_SHA)throw new Error('exact source required');
const bin=resolve('target/release/unimatrix'),dir=resolve('evidence/durable-log');mkdirSync(dir,{mode:0o700});
const log='log:'+'42'.repeat(32),cases=[];
function cli(name,args,{exit=0,error}={}){const r=spawnSync(bin,args,{encoding:'utf8',timeout:10000,maxBuffer:1024*1024});writeFileSync(join(dir,name+'.log'),(r.stdout??'')+'\n'+(r.stderr??''));if(r.status!==exit)throw new Error(name+': '+r.status+' '+r.stderr);if(error&&JSON.parse(r.stderr).error!==error)throw new Error(name+': incorrect failure');cases.push({name,exit:r.status,expected_result_observed:true});return r.stdout;}
const json=(name,args,options)=>JSON.parse(cli(name,args,options));
const state=join(dir,'state'),one=join(dir,'one'),two=join(dir,'two');writeFileSync(one,'public event one');writeFileSync(two,'public event two');
const empty=json('init',['log','state','init',state,'--log',log]);
cli('init-no-clobber',['log','state','init',state,'--log',log],{exit:4,error:'local_io'});
const append=(name,p,parent,file)=>json(name,['log','state','append',p,'--expect-root',parent.root,'--expect-size',String(parent.size),'--entry',file]);
const first=append('first',state,empty,one);
if(first.operation!=='appended'||first.size!==1||first.mathematical!=='not_evaluated')throw new Error('append scope');
const retry=append('retry',state,empty,one);
if(retry.operation!=='previously_recorded'||retry.size!==1)throw new Error('duplicate changed history');
cli('stale-parent',['log','state','append',state,'--expect-root',empty.root,'--expect-size','0','--entry',two],{exit:2,error:'log_parent_mismatch'});
const second=append('second',state,first,two),snapshot=join(dir,'snapshot');
json('export',['log','state','export',state,'--output',snapshot]);
cli('export-no-clobber',['log','state','export',state,'--output',snapshot],{exit:4,error:'local_io'});
const inclusion=join(dir,'inclusion.json'),consistency=join(dir,'consistency.json');
cli('inclusion',['log','inclusion',snapshot,'--index','0','--output',inclusion]);
cli('check-inclusion',['transparency','inclusion','--leaf',one,'--index','0','--size','2','--root',second.root,'--path',inclusion]);
cli('consistency',['log','consistency',snapshot,'--first-size','1','--output',consistency]);
cli('check-consistency',['transparency','consistency','--first-size','1','--second-size','2','--first-root',first.root,'--second-root',second.root,'--path',consistency]);
// Exact completed pending pointer: recovery advances once without a fresh append.
writeFileSync(join(state,'current'),first.checkpoint);writeFileSync(join(state,'pending'),second.checkpoint,{mode:0o600});
const recovered=json('recover',['log','state','status',state]);
if(recovered.size!==2||existsSync(join(state,'pending'))||recovered.operation!=='revalidated')throw new Error('pending recovery');
// Explicit retry can recover a complete orphan snapshot.
writeFileSync(join(state,'current'),first.checkpoint);
if(append('recover-orphan',state,first,two).operation!=='recovered_record')throw new Error('orphan marked fresh');
const bad=join(dir,'bad');const badEmpty=json('bad-init',['log','state','init',bad,'--log',log]);
const badFirst=append('bad-first',bad,badEmpty,two),badSecond=append('bad-second',bad,badFirst,one);
const filename=id=>'checkpoint-'+id.split(':').at(-1);
copyFileSync(join(bad,'snapshots',filename(badSecond.checkpoint)),join(state,'snapshots',filename(badSecond.checkpoint)));chmodSync(join(state,'snapshots',filename(badSecond.checkpoint)),0o600);
writeFileSync(join(state,'current'),first.checkpoint);writeFileSync(join(state,'pending'),badSecond.checkpoint,{mode:0o600});
cli('changed-prefix',['log','state','status',state],{exit:2,error:'log_prefix_changed'});
if(readFileSync(join(state,'current'),'utf8')!==first.checkpoint)throw new Error('bad pending replaced current');
const large=join(dir,'oversize');writeFileSync(large,Buffer.alloc(65537));
cli('entry-limit',['log','state','append',bad,'--expect-root',badSecond.root,'--expect-size','2','--entry',large],{exit:2,error:'file_limit'});
const raced=join(dir,'concurrent'),initial=json('race-init',['log','state','init',raced,'--log',log]);
const args=['log','state','append',raced,'--expect-root',initial.root,'--expect-size','0','--entry',one];
const race=()=>new Promise((resolve,reject)=>{const c=spawn(bin,args,{stdio:['ignore','pipe','pipe']});let out='',err='';c.stdout.on('data',b=>out+=b);c.stderr.on('data',b=>err+=b);c.on('error',reject);c.on('close',exit=>resolve({exit,out,err}));});
const results=await Promise.all(Array.from({length:8},race));
if(results.filter(r=>r.exit===0&&JSON.parse(r.out).operation==='appended').length!==1)throw new Error('multiple appended records');
for(const r of results){if(r.exit!==0&&(r.exit!==2||JSON.parse(r.err).error!=='state_busy'))throw new Error('unexpected concurrent failure');}
if(json('race-status',['log','state','status',raced]).size!==1)throw new Error('race duplicated event');
cases.push({name:'concurrent-writers',expected_result_observed:true});
const result={source:process.env.GITHUB_SHA,cases,scope:'private persisted log, controlled interruption and races; not real power loss, publication authority or independent operators'};
writeFileSync(join(dir,'result.json'),JSON.stringify(result,null,2));console.log('UNIMATRIX_DURABLE_LOG '+JSON.stringify(result));
