import {admit,inventory,filenames} from '../verification/checker-probe/convergence-publication.mjs';
import {readFileSync} from 'node:fs';import {createHash} from 'node:crypto';
const manifest=readFileSync('proofs/local-verification-manifest.json'),source='a'.repeat(40);
const ctx={source,repo:'abakuc/unimatrix',ref:'refs/heads/main',actor:'85080'};
const proof={candidate:source,control:'3533050712600c98f84e9f1be6799d3fdf6cfc61',evaluator:'f01cced84a206cb1085411bfb3b7c5b16690be53',prepare_step_outcome:'success',gate_step_outcome:'success',model_error:null,model_result_status:'checked',model_count:JSON.parse(manifest).length,receipt:{status:'checked',cleanup:'confirmed',network:'none',source_commits:{unimatrix:source},evaluator_sha256:'sha256:01052514a188b5915c64f06ef776d47fcd68217c8c3ae872bdf9999ff2f8f126',required_manifest_sha256:'sha256:c45cf5644c9c81d3dc93d962c001887b03a7ccbd3b65bfea02c96ea63a6684f7',manifest_sha256:'sha256:'+createHash('sha256').update(manifest).digest('hex')}};
const v={schema:'unimatrix.public-knowledge-example.v1',source,package:'umx:1:package:sha256:'+'b'.repeat(64),assets:filenames.map(name=>({name,size:1,sha256:'c'.repeat(64)}))},names=[...filenames,'inventory.json'];
const cases=[];
function test(name,change,reject){const c=structuredClone(ctx),p=structuredClone(proof),i=structuredClone(v),n=[...names];change(c,p,i,n);let failed=false;try{admit(c,p,manifest);inventory(JSON.stringify(i),source,n);}catch{failed=true;}if(failed!==reject)throw Error(name);cases.push({name,rejected:failed,expected_result_observed:true});}
test('valid',()=>{},false);
for(const [name,change] of [
 ['wrong-actor',c=>c.actor='1'],['wrong-branch',c=>c.ref='refs/heads/other'],['wrong-repository',c=>c.repo='nkhine/gohtmxelm'],
 ['wrong-source',(c,p)=>p.candidate='b'.repeat(40)],['unreviewed-controller',(c,p)=>p.control='0'.repeat(40)],['failed-proof',(c,p)=>p.receipt.status='failed'],['missing-cleanup',(c,p)=>p.receipt.cleanup='unknown'],['wrong-manifest',(c,p)=>p.receipt.manifest_sha256='sha256:'+'0'.repeat(64)],['missing-model',(c,p)=>p.model_count--],['failed-step',(c,p)=>p.gate_step_outcome='failure'],
 ['private-log',(c,p,i,n)=>n.push('raw-private.log')],['private-inventory-entry',(c,p,i)=>i.assets.push({name:'customer.json',size:1,sha256:'c'.repeat(64)})],['removed-licence',(c,p,i,n)=>n.splice(n.indexOf('LEAN-LICENSE'),1)],['wrong-artifact-source',(c,p,i)=>i.source='b'.repeat(40)],['oversize',(c,p,i)=>i.assets[0].size=16777217],['malformed-digest',(c,p,i)=>i.assets[0].sha256='unsupported'],['duplicate-entry',(c,p,i)=>i.assets.push(i.assets[0])]
])test(name,change,true);
console.log('UNIMATRIX_CONVERGENCE_PUBLICATION_CONTROLS '+JSON.stringify({source:process.env.GITHUB_SHA,cases,scope:'publication input/allowlist controls; no GitHub or proof authenticity claim'}));
