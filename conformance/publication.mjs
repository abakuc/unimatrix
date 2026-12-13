// Independent signing/framing oracle. Offline preflight is not registry publication.
import {mkdtempSync,readFileSync,writeFileSync,rmSync,statSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join,resolve} from 'node:path';
import {spawnSync} from 'node:child_process';
import {createHash,createPrivateKey,createPublicKey,sign,verify} from 'node:crypto';
const root=mkdtempSync(join(tmpdir(),'unimatrix-publication-')),binary=resolve('target/release/unimatrix'),cases=[];
const source=resolve('conformance/retrieval.umxb'),packageId=readFileSync('conformance/retrieval.expected','utf8').trim();
const seed=Buffer.alloc(32,53),key=createPrivateKey({key:Buffer.concat([Buffer.from('302e020100300506032b657004220420','hex'),seed]),format:'der',type:'pkcs8'}),pub=createPublicKey(key),publicBytes=pub.export({format:'der',type:'spki'}).subarray(-32);
const type='application/vnd.unimatrix.publication-intent.v1+json',pae=(t,p)=>Buffer.concat([Buffer.from(`DSSEv1 ${Buffer.byteLength(t)} ${t} ${p.length} `),p]);
function id(kind,bytes){const k=Buffer.from(kind),n=Buffer.alloc(2),s=Buffer.alloc(8);n.writeUInt16BE(k.length);s.writeBigUInt64BE(BigInt(bytes.length));return `umx:1:${kind}:sha256:`+createHash('sha256').update(Buffer.concat([Buffer.from('unimatrix\0v1\0'),n,k,s,bytes])).digest('hex');}
function cli(name,args,expected=0){const r=spawnSync(binary,args,{encoding:'utf8',timeout:10000,maxBuffer:65536});if(r.status!==expected)throw Error(name+': '+r.status+' '+r.stderr);cases.push({name,exit:expected,expected_result_observed:true});return expected===0?JSON.parse(r.stdout):null;}
try {
 const policyPath=join(root,'policy'),reviewPath=join(root,'review'),intentPath=join(root,'intent'),envelopePath=join(root,'envelope'),publicPath=join(root,'public'),seedPath=join(root,'seed');
 writeFileSync(publicPath,publicBytes);writeFileSync(seedPath,seed,{mode:0o600});
 const policy={licences:['MIT'],publishers:[{key:'ed25519:'+publicBytes.toString('hex'),state:{status:'active'},valid_from:10,valid_until:90}],registry:'registry:'+'a'.repeat(64),schema:'unimatrix.publication-policy.v1',valid_from:5,valid_until:100};
 writeFileSync(policyPath,JSON.stringify(policy));const policyId=id('policy',Buffer.from(JSON.stringify(policy)));
 if(cli('independent-policy-identity',['publication','policy',policyPath]).policy!==policyId)throw Error('policy identity');
 cli('review-inventory',['disclosure','inventory','--offline',source,'--expect',packageId,'--output',reviewPath]);
 const review=JSON.parse(readFileSync(reviewPath));for(const r of review.records)r.decision='cleared';writeFileSync(reviewPath,JSON.stringify(review));
 const intent={expires_at:80,not_before:20,package:packageId,policy:policyId,registry:policy.registry,review:id('evidence',Buffer.from(JSON.stringify(review))),rights:'redistribution_permitted',schema:'unimatrix.publication-intent.v1'};
 function nodeEnvelope(v,t=type){const payload=Buffer.from(JSON.stringify(v));return JSON.stringify({payload:payload.toString('base64'),payloadType:t,signatures:[{sig:sign(null,pae(t,payload),key).toString('base64')}]});}
 function check(name,v=intent,at=30,expected=0,t=type){writeFileSync(envelopePath,nodeEnvelope(v,t));const out=cli(name,['publication','check','--offline',source,'--expect',packageId,'--review',reviewPath,'--intent',envelopePath,'--public-key',publicPath,'--policy',policyPath,'--at',String(at)],expected);if(out&&(out.publication!=='not_performed'||out.mathematical!=='not_evaluated'||out.policy_authority!=='caller_selected'))throw Error('overstated scope');}
 check('node-signed-intent');
 for(const t of [0,19,80,90,100])check('outside-time-'+t,intent,t,2);
 for(const field of ['package','policy','review','registry']){const changed={...intent,[field]:intent[field].replace(/.$/,c=>c==='c'?'d':'c')};check('wrong-'+field,changed,30,2);}
 check('wrong-envelope-type',intent,30,2,'application/vnd.unimatrix.release.v1+json');
 for(const decision of ['restricted','unreviewed']){const changed=structuredClone(review);changed.records[0].decision=decision;writeFileSync(reviewPath,JSON.stringify(changed));check('signed-'+decision,{...intent,review:id('evidence',Buffer.from(JSON.stringify(changed)))},30,2);}
 writeFileSync(reviewPath,JSON.stringify(review));
 const revoked=structuredClone(policy);revoked.publishers[0].state={status:'revoked',effective_at:30};writeFileSync(policyPath,JSON.stringify(revoked));check('revoked-even-with-exact-policy',{...intent,policy:id('policy',Buffer.from(JSON.stringify(revoked)))},30,2);
 const denied=structuredClone(policy);denied.licences=['BSD-3-Clause'];writeFileSync(policyPath,JSON.stringify(denied));check('licence-not-approved',{...intent,policy:id('policy',Buffer.from(JSON.stringify(denied)))},30,2);
 writeFileSync(policyPath,JSON.stringify(policy));writeFileSync(intentPath,JSON.stringify(intent));const signedPath=join(root,'rust-envelope');
 cli('rust-sign',['publication','sign',intentPath,'--key',seedPath,'--output',signedPath]);
 const signed=JSON.parse(readFileSync(signedPath)),payload=Buffer.from(signed.payload,'base64');if(!verify(null,pae(type,payload),pub,Buffer.from(signed.signatures[0].sig,'base64'))||!payload.equals(Buffer.from(JSON.stringify(intent))))throw Error('independent signature/binding');
 if((statSync(signedPath).mode&0o777)!==0o600)throw Error('private output');
 cli('signature-output-no-clobber',['publication','sign',intentPath,'--key',seedPath,'--output',signedPath],4);
 const result={source:process.env.GITHUB_SHA,cases,scope:'offline publication preflight and independent signature vectors; no registry, legal-rights or independent-operator qualification'};writeFileSync('evidence/publication.json',JSON.stringify(result,null,2)+'\n');console.log('UNIMATRIX_PUBLICATION_CONTROLS '+JSON.stringify(result));
}finally{rmSync(root,{recursive:true,force:true});}
