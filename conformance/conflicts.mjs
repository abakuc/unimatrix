// Independent Node/OpenSSL signatures and set-comparison oracle; public test keys.
import {createPrivateKey,createPublicKey,sign,createHash} from 'node:crypto';
import {mkdtempSync,writeFileSync,readFileSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {resolve,join} from 'node:path';
import {spawnSync} from 'node:child_process';
const temp=mkdtempSync(join(tmpdir(),'unimatrix-conflicts-')),binary=resolve('target/release/unimatrix');
const hash=b=>createHash('sha256').update(b).digest('hex');
const id=(kind)=>{const bytes=Buffer.from(kind),k=bytes,n=Buffer.alloc(2),s=Buffer.alloc(8);n.writeUInt16BE(k.length);s.writeBigUInt64BE(BigInt(bytes.length));return `umx:1:${kind}:sha256:`+hash(Buffer.concat([Buffer.from('unimatrix\0v1\0'),n,k,s,bytes]));};
const expected=Object.fromEntries(['package','proof','statement','policy','configuration','dependencies','toolchain'].map(k=>[k,id(k==='dependencies'?'dependency':k)]));
const dimensions=['integrity','mathematical','specification','implementation','empirical'];
const base=Object.fromEntries(dimensions.map(d=>[d,d==='integrity'?'passed':'not_evaluated']));
const type='application/vnd.unimatrix.native-lean-replay.v1+json';
function signed(results,seed=1,raw=null) {
 const key=createPrivateKey({key:Buffer.concat([Buffer.from('302e020100300506032b657004220420','hex'),Buffer.alloc(32,seed)]),format:'der',type:'pkcs8'});
 const pub='ed25519:'+createPublicKey(key).export({format:'der',type:'spki'}).subarray(-32).toString('hex');
 const payload=Buffer.from(raw??JSON.stringify({schema:'unimatrix.native-lean-replay.v1',expected,results}));
 const message=Buffer.concat([Buffer.from(`DSSEv1 ${type.length} ${type} ${payload.length} `),payload]);
 const envelope=JSON.stringify({payload:payload.toString('base64'),payloadType:type,signatures:[{sig:sign(null,message,key).toString('base64')}]});
 return {transport:{key:pub,envelope_base64:Buffer.from(envelope).toString('base64')},results,payload};
}
const cases=[];
function call(name,reports,exit,error=null,request=expected) {
 writeFileSync(join(temp,'request'),JSON.stringify(request));
 const transport=JSON.stringify(reports.map(r=>r.transport));writeFileSync(join(temp,'reports'),transport);
 const r=spawnSync('sudo',['unshare','--net','--','runuser','-u','runner','--',binary,'reports','inspect','--request',join(temp,'request'),'--reports',join(temp,'reports')],{env:{PATH:'/usr/bin:/bin',LANG:'C.UTF-8'},encoding:'utf8',timeout:30000,maxBuffer:1048576});
 if(r.status!==exit||(error&&JSON.parse(r.stderr).error!==error))throw new Error(`${name}: ${r.status} ${r.stderr}`);
 if(readFileSync(join(temp,'reports'),'utf8')!==transport)throw new Error('input changed');
 cases.push({name,exit,expected_result_observed:true,network_disabled:true});
 if(error)return;
 const out=JSON.parse(r.stdout),inspection=out.inspection;
 if(out.execution!=='not_performed'||Object.values(out.results).some(v=>v!=='not_evaluated')||out.operator_independence!=='not_established'||out.environment_equivalence!=='not_established')throw new Error('overstated assurance');
 if(inspection.observations.length!==reports.length)throw new Error('discarded observations');
 reports.forEach((r,i)=>{const o=inspection.observations[i];if(o.key!==r.transport.key||o.report_sha256!==hash(r.payload)||JSON.stringify(o.claims)!==JSON.stringify(Object.fromEntries(dimensions.map(d=>[d,r.results[d]]))))throw new Error('wrong observation binding');});
 let differing=false;
 for(const d of dimensions){const claims=[...new Set(reports.map(r=>r.results[d]))].sort();const observed=inspection[d];if(JSON.stringify([...observed.claims].sort())!==JSON.stringify(claims)||observed.agreement!==(claims.length===0?'no_claims':claims.length===1?'one_claim':'differing_claims'))throw new Error('set oracle mismatch');differing ||= claims.length>1;}
 if(inspection.finding!==(reports.length===0?'no_reports':differing?'differing_claims':'no_differing_claims'))throw new Error('incorrect finding');
}
try {
 const yes=signed({...base,mathematical:'passed'}),no=signed({...base,mathematical:'failed'},2);
 call('empty',[],0);call('one',[yes],0);call('duplicate',[yes,yes],0);
 call('minority-failure-preserved',[yes,yes,yes,no],5);call('permuted',[no,yes,yes,yes],5);
 call('same-key-disagreement',[yes,signed({...base,mathematical:'inconclusive'})],5);
 for(const d of dimensions)call(`dimension-${d}`,[signed(base),signed({...base,[d]:'restricted'})],5);
 call('reproduced-claim-not-local-reproduction',[signed({...base,empirical:'reproduced'})],0);
 call('unsupported-value',[signed({...base,mathematical:'probably'})],2,'unsupported_report_claims');
 call('missing-dimension',[signed({mathematical:'passed'})],2,'unsupported_report_claims');
 call('extra-dimension',[signed({...base,unknown:'passed'})],2,'unsupported_report_claims');
 const raw=JSON.stringify({schema:'unimatrix.native-lean-replay.v1',expected,results:base});
 call('duplicate-results',[signed(base,1,raw.replace('"results":','"results":{},"results":'))],2,'unsupported_report_claims');
 call('duplicate-dimension',[signed(base,1,raw.replace('"integrity":','"integrity":"failed","integrity":'))],2,'unsupported_report_claims');
 call('wrong-request',[yes],2,'report_binding_mismatch',{...expected,package:id('proof').replace(':proof:',':package:')});
 call('wrong-key',[{...yes,transport:{...yes.transport,key:no.transport.key}}],2,'invalid_signature');
 call('too-many',Array(65).fill(yes),2,'policy_report_limit');
 const result={source:process.env.GITHUB_SHA,scope:'authenticated claims only; no truth voting or independent operators',cases};
 writeFileSync('evidence/conflicts.json',JSON.stringify(result,null,2)+'\n');console.log('UNIMATRIX_CONFLICTS '+JSON.stringify(result));
} finally {rmSync(temp,{recursive:true,force:true});}
