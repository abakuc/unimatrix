import {vectors} from './portable-vectors.mjs';
import {createPublicKey,verify} from 'node:crypto';
import {mkdtempSync,readFileSync,writeFileSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join,resolve} from 'node:path';
import {spawnSync} from 'node:child_process';
const temp=mkdtempSync(join(tmpdir(),'unimatrix-witness-')),binary=resolve('target/release/unimatrix');const cases=[];
function call(name,args,exit=0,error=null){const r=spawnSync('sudo',['unshare','--net','--','runuser','-u','runner','--',binary,...args],{env:{PATH:'/usr/bin:/bin',LANG:'C.UTF-8'},encoding:'utf8',timeout:30000,maxBuffer:65536});if(r.status!==exit||(error&&JSON.parse(r.stderr).error!==error))throw new Error(`${name}: ${r.status} ${r.stderr}`);cases.push({name,exit,expected_result_observed:true,network_disabled:true});return r;}
try {
 const valid=JSON.parse(vectors().find(v=>v.name==='witness-valid').input);
 const request=join(temp,'request'),envelope=join(temp,'envelope'),publicFile=join(temp,'public'),seed=join(temp,'seed');
 writeFileSync(request,valid.request);writeFileSync(envelope,Buffer.from(valid.envelope_base64,'base64'));writeFileSync(publicFile,Buffer.from(valid.key.slice('ed25519:'.length),'hex'));writeFileSync(seed,Buffer.alloc(32,2),{mode:0o600});
 const args=['witness','verify',envelope,'--request',request,'--public-key',publicFile];
 const checked=JSON.parse(call('verify-independent-witness',args).stdout);
 if(checked.scope!=='append_only_relationship'||checked.consistency!=='reproduced_locally'||checked.results.mathematical!=='not_evaluated')throw new Error('witness overstated');
 const output=join(temp,'signed');const signArgs=['witness','checkpoint','--request',request,'--key',seed,'--output',output];
 const signed=JSON.parse(call('sign-after-local-reproduction',signArgs).stdout);
 if(signed.attestation!==checked.attestation)throw new Error('witness content ID mismatch');
 const result=JSON.parse(readFileSync(output));const payload=Buffer.from(result.payload,'base64');const type='application/vnd.unimatrix.witness.v1+json';
 const key=createPublicKey({key:Buffer.concat([Buffer.from('302a300506032b6570032100','hex'),readFileSync(publicFile)]),format:'der',type:'spki'});
 if(result.payloadType!==type||!verify(null,Buffer.concat([Buffer.from(`DSSEv1 ${type.length} ${type} ${payload.length} `),payload]),key,Buffer.from(result.signatures[0].sig,'base64')))throw new Error('independent witness verification failed');
 call('witness-no-clobber',signArgs,4,'local_io');
 for(const v of vectors().filter(v=>v.name.startsWith('witness-')&&v.expect.status==='rejected')) {
  const input=JSON.parse(v.input);writeFileSync(request,input.request);writeFileSync(envelope,Buffer.from(input.envelope_base64,'base64'));writeFileSync(publicFile,Buffer.from(input.key.slice('ed25519:'.length),'hex'));
  call(v.name,args,2,v.expect.error);
 }
 const evidence={source:process.env.GITHUB_SHA,scope:'offline pair witnessing, no global split-view guarantee or independent operator',cases};writeFileSync('evidence/witness.json',JSON.stringify(evidence,null,2)+'\n');console.log('UNIMATRIX_WITNESS '+JSON.stringify(evidence));
} finally {rmSync(temp,{recursive:true,force:true});}
