import {vectors} from './portable-vectors.mjs';
import {mkdtempSync,readFileSync,writeFileSync,rmSync,readdirSync,symlinkSync,unlinkSync,chmodSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join,resolve} from 'node:path';
import {spawn,spawnSync} from 'node:child_process';
import {createPublicKey,verify} from 'node:crypto';
const root=mkdtempSync(join(tmpdir(),'unimatrix-durable-witness-')),binary=resolve('target/release/unimatrix'),cases=[];
function call(name,args,exit=0){const r=spawnSync(binary,args,{encoding:'utf8',timeout:10000,maxBuffer:65536});if(r.status!==exit)throw Error(`${name}: ${r.status} ${r.stderr}`);cases.push({name,exit,expected_result_observed:true});return exit===0?JSON.parse(r.stdout):JSON.parse(r.stderr);}
const valid=JSON.parse(vectors().find(v=>v.name==='witness-valid').input),request=JSON.parse(valid.request);
const initial=join(root,'initial'),next=join(root,'next'),proof=join(root,'proof'),registry=join(root,'registry-public'),witness=join(root,'witness-public'),seed=join(root,'seed'),state=join(root,'state');
writeFileSync(initial,Buffer.from(request.previous_envelope_base64,'base64'));writeFileSync(next,Buffer.from(request.next_envelope_base64,'base64'));writeFileSync(proof,JSON.stringify(request.path));writeFileSync(registry,Buffer.from(request.key.slice(8),'hex'));writeFileSync(witness,Buffer.from(valid.key.slice(8),'hex'));writeFileSync(seed,Buffer.alloc(32,2),{mode:0o600});
const init=dir=>['witness','state','init',dir,'--log',request.log,'--registry-key',registry,'--witness-key',witness,'--checkpoint',initial];
const advance=(dir,out,checkpoint=next,key=seed)=>['witness','state','advance',dir,'--checkpoint',checkpoint,'--proof',proof,'--key',key,'--output',out];
const status=dir=>['witness','state','status',dir];
try {
 call('explicit-initial-anchor',init(state));call('no-clobber-initial-state',init(state),4);const start=call('initial-chain-revalidation',status(state));
 if(start.attestation!==null||start.mathematical!=='not_evaluated')throw Error('initial claim');
 const incompatible=JSON.parse(JSON.parse(vectors().find(v=>v.name==='witness-incompatible-checkpoints').input).request);const conflicting=join(root,'conflicting');writeFileSync(conflicting,Buffer.from(incompatible.next_envelope_base64,'base64'));
 call('authenticated-equivocation-keeps-anchor',advance(state,join(root,'bad'),conflicting),2);const conflictState=call('conflict-retained',status(state));if(conflictState.conflicts!==1||conflictState.checkpoint!==start.checkpoint)throw Error('conflict changed anchor');
 const wrong=join(root,'wrong-seed');writeFileSync(wrong,Buffer.alloc(32,3),{mode:0o600});call('wrong-witness-key',advance(state,join(root,'wrong'),next,wrong),2);
 writeFileSync(proof,'[]');call('missing-consistency-path',advance(state,join(root,'missing')),2);writeFileSync(proof,JSON.stringify(request.path));
 const output=join(root,'first-signature'),result=call('durable-observation',advance(state,output));if(!result.fresh_observation||result.mathematical!=='not_evaluated')throw Error('fresh scope');
 const signature=JSON.parse(readFileSync(output)),payload=Buffer.from(signature.payload,'base64'),type='application/vnd.unimatrix.witness.v1+json';const pub=createPublicKey({key:Buffer.concat([Buffer.from('302a300506032b6570032100','hex'),readFileSync(witness)]),format:'der',type:'spki'});if(!verify(null,Buffer.concat([Buffer.from(`DSSEv1 ${type.length} ${type} ${payload.length} `),payload]),pub,Buffer.from(signature.signatures[0].sig,'base64')))throw Error('independent signature');
 const repeat=join(root,'repeat'),retried=call('retry-is-not-new-observation',advance(state,repeat));if(retried.fresh_observation||!readFileSync(output).equals(readFileSync(repeat)))throw Error('retry changed signature');
 call('output-no-clobber',advance(state,repeat),4);const before=call('restart-revalidates-chain',status(state));
 call('rollback-checkpoint-rejected',advance(state,join(root,'rollback'),initial),2);if(call('rollback-preserves-anchor',status(state)).checkpoint!==before.checkpoint)throw Error('rollback');
 const head=join(state,'current.json'),headBytes=readFileSync(head),id=JSON.parse(headBytes),record=join(state,'records','attestation-'+id.split(':').at(-1)),recordBytes=readFileSync(record);
 writeFileSync(record,'{}');call('tampered-record-rejected',status(state),2);writeFileSync(record,recordBytes);
 const cyclic=JSON.parse(recordBytes);cyclic.previous=id;writeFileSync(record,JSON.stringify(cyclic));call('cyclic-record-chain-rejected',status(state),2);writeFileSync(record,recordBytes);
 unlinkSync(record);symlinkSync(initial,record);call('record-symlink-rejected',status(state),4);unlinkSync(record);writeFileSync(record,recordBytes,{mode:0o600});
 writeFileSync(head,'null');writeFileSync(join(state,'current.pending'),headBytes,{mode:0o600});const recovery=call('interrupted-pointer-explicit-retry',advance(state,join(root,'recovered')));if(recovery.operation!=='recovered_previously_signed_observation'||recovery.fresh_observation)throw Error('recovery invented fresh observation');if(!readFileSync(head).equals(headBytes))throw Error('head recovery');
 const concurrent=join(root,'concurrent');call('concurrent-state-init',init(concurrent));
 const replies=await Promise.all(Array.from({length:8},(_,i)=>new Promise((resolve,reject)=>{const child=spawn(binary,advance(concurrent,join(root,'concurrent-'+i)));let out='',err='';child.stdout.on('data',b=>out+=b);child.stderr.on('data',b=>err+=b);child.on('error',reject);child.on('close',code=>{if(code===0)resolve(JSON.parse(out));else if(code===2&&JSON.parse(err).error==='state_busy')resolve({busy:true});else reject(Error('concurrent '+code+' '+err));});})));
 if(replies.filter(r=>r.fresh_observation===true).length!==1||readdirSync(join(concurrent,'records')).length!==1)throw Error('duplicate durable observations');cases.push({name:'concurrent-advancers-serialize-one-fresh-receipt',expected_result_observed:true});
 const brokenOutput=join(root,'occupied');writeFileSync(brokenOutput,'preserve');const afterFailure=join(root,'after-output-failure');call('output-failure-state-init',init(afterFailure));call('output-failure-after-commit',advance(afterFailure,brokenOutput),4);const recovered=call('retry-after-lost-output',advance(afterFailure,join(root,'lost-output-retry')));if(recovered.fresh_observation||readFileSync(brokenOutput,'utf8')!=='preserve')throw Error('output recovery');
 chmodSync(state,0o777);call('unsafe-state-permissions',status(state),2);chmodSync(state,0o700);
 const resultEvidence={source:process.env.GITHUB_SHA,cases,scope:'persistent local witness, controlled interruption and independent signature check; not power-loss proof, gossip or independent operator'};writeFileSync('evidence/durable-witness.json',JSON.stringify(resultEvidence,null,2)+'\n');console.log('UNIMATRIX_DURABLE_WITNESS '+JSON.stringify(resultEvidence));
}finally{rmSync(root,{recursive:true,force:true});}
