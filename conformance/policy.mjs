// Independent Node/OpenSSL signers, canonical identity and policy oracle.
import {createPrivateKey,createPublicKey,sign,createHash} from 'node:crypto';
import {mkdtempSync,writeFileSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {resolve,join} from 'node:path';
import {spawnSync} from 'node:child_process';
const temp=mkdtempSync(join(tmpdir(),'unimatrix-policy-')),binary=resolve('target/release/unimatrix');
const hash=b=>createHash('sha256').update(b).digest('hex');
const id=(kind,bytes)=>{const k=Buffer.from(kind),n=Buffer.alloc(2),s=Buffer.alloc(8);n.writeUInt16BE(k.length);s.writeBigUInt64BE(BigInt(bytes.length));return `umx:1:${kind}:sha256:`+hash(Buffer.concat([Buffer.from('unimatrix\0v1\0'),n,k,s,bytes]));};
const expected=Object.fromEntries(['package','proof','statement','policy','configuration','dependencies','toolchain'].map(k=>[k,id(k==='dependencies'?'dependency':k,Buffer.from(k))]));
const type='application/vnd.unimatrix.native-lean-replay.v1+json';
const keys=[1,2,3,4].map(i=>{
 const key=createPrivateKey({key:Buffer.concat([Buffer.from('302e020100300506032b657004220420','hex'),Buffer.alloc(32,i)]),format:'der',type:'pkcs8'});
 const pub='ed25519:'+createPublicKey(key).export({format:'der',type:'spki'}).subarray(-32).toString('hex');
 const payload=Buffer.from(JSON.stringify({schema:'unimatrix.native-lean-replay.v1',expected,results:{mathematical:'failed'}}));
 const message=Buffer.concat([Buffer.from(`DSSEv1 ${type.length} ${type} ${payload.length} `),payload]);
 const envelope=JSON.stringify({payload:payload.toString('base64'),payloadType:type,signatures:[{keyid:'not an operator',sig:sign(null,message,key).toString('base64')}]});
 return {key:pub,envelope_base64:Buffer.from(envelope).toString('base64')};
});
const policy={keys:keys.slice(0,3).map((k,i)=>({key:k.key,operator:'operator:'+(i<2?'1':'2').padStart(64,'0'),valid_from:10,valid_until:90})).sort((a,b)=>a.key<b.key?-1:1),minimum_operators:2,revocations:[],schema:'unimatrix.report-provenance-policy.v1',valid_from:5,valid_until:100};
const cases=[];
function call(name,p,reports,at,exit,error=null) {
 writeFileSync(join(temp,'policy'),typeof p==='string'?p:JSON.stringify(p));writeFileSync(join(temp,'reports'),JSON.stringify(reports));
 const r=spawnSync('sudo',['unshare','--net','--','runuser','-u','runner','--',binary,'policy','evaluate','--request',join(temp,'request'),'--policy',join(temp,'policy'),'--reports',join(temp,'reports'),'--at',String(at)],{env:{PATH:'/usr/bin:/bin',LANG:'C.UTF-8'},encoding:'utf8',timeout:30000,maxBuffer:65536});
 if(r.status!==exit||(error&&JSON.parse(r.stderr).error!==error))throw new Error(`${name}: ${r.status} ${r.stderr}`);
 cases.push({name,exit,expected_result_observed:true,network_disabled:true});
 if(exit===2)return;
 const out=JSON.parse(r.stdout);
 if(out.results.mathematical!=='not_evaluated'||out.execution!=='not_performed'||out.scope!=='signature_provenance'||out.operator_independence!=='policy_assumption')throw new Error('policy overstated assurance');
 const active=p.valid_from<=at&&at<p.valid_until;
 const ops=new Set(reports.map(r=>p.keys.find(k=>k.key===r.key)).filter(k=>k&&active&&k.valid_from<=at&&at<k.valid_until&&!p.revocations.some(r=>r.key===k.key&&r.effective_at<=at)).map(k=>k.operator));
 if(out.evaluation.eligible_operators!==ops.size||out.evaluation.policy!==id('policy',Buffer.from(JSON.stringify(p))))throw new Error('independent count or canonical identity mismatch');
 return out;
}
try {
 writeFileSync(join(temp,'request'),JSON.stringify(expected));
 const a=call('two-operators',policy,[keys[0],keys[2]],20,0);
 const b=call('permutation-duplicate',policy,[keys[2],keys[0],keys[0]],20,0);
 if(JSON.stringify(a)!==JSON.stringify(b))throw new Error('permutation or duplication changed result');
 call('two-nodes-one-operator',policy,[keys[0],keys[1]],20,5);
 call('unknown-key',policy,[keys[0],keys[3]],20,5);
 call('empty-reports',policy,[],20,5);
 for(const at of [4,5,9,10,89,90,99,100])call(`boundary-${at}`,policy,[keys[0],keys[2]],at,at>=10&&at<90?0:5);
 const revoked={...policy,revocations:[{effective_at:20,key:keys[2].key}]};
 call('before-revocation',revoked,[keys[0],keys[2]],19,0);call('at-revocation',revoked,[keys[0],keys[2]],20,5);
 call('duplicate-policy-key',{...policy,keys:[policy.keys[0],policy.keys[0]]},[],20,2,'policy_keys_not_unique_sorted');
 call('unknown-revocation',{...policy,revocations:[{effective_at:1,key:keys[3].key}]},[],20,2,'unknown_revocation_key');
 call('unknown-field',{...policy,ignored:true},[],20,2,'invalid_provenance_policy');
 call('duplicate-field','{"schema":"x",'+JSON.stringify(policy).slice(1),[],20,2,'invalid_provenance_policy');
 call('wrong-signing-key',policy,[{...keys[0],key:keys[2].key}],20,2,'invalid_signature');
 writeFileSync(join(temp,'request'),JSON.stringify({...expected,package:id('package',Buffer.from('different'))}));
 call('wrong-request',policy,[keys[0]],20,2,'report_binding_mismatch');
 const result={source:process.env.GITHUB_SHA,scope:'signature provenance only; Node oracle and offline CLI; no operator identity proof',cases};
 writeFileSync('evidence/policy.json',JSON.stringify(result,null,2)+'\n');console.log('UNIMATRIX_POLICY '+JSON.stringify(result));
} finally {rmSync(temp,{recursive:true,force:true});}
