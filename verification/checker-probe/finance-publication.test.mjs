import test from 'node:test';
import assert from 'node:assert/strict';
import {filenames,inventory,admitFinance as admit} from './finance-publication.mjs';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
const source='a'.repeat(40), names=[...filenames,'inventory.json'];
const packet={schema:'unimatrix.public-knowledge-example.v1',source,package:'umx:1:package:sha256:'+'b'.repeat(64),assets:filenames.map(name=>({name,size:1,sha256:'c'.repeat(64)}))};
test('finance disclosure accepts only the exact public asset inventory',()=>{
 assert.equal(inventory(JSON.stringify(packet),source,names).source,source);
 for(const changed of [names.slice(1),[...names,'customer-records.json']])assert.throws(()=>inventory(JSON.stringify(packet),source,changed));
 for(const change of [{source:'d'.repeat(40)},{assets:[...packet.assets].reverse()},{assets:packet.assets.map(a=>({...a,size:16777217}))}])assert.throws(()=>inventory(JSON.stringify({...packet,...change}),source,names));
});
test('finance release reuses exact protected-source and owner authority gate',()=>{
 for(const context of [{repo:'foreign',ref:'refs/heads/main',actor:'85080',source},{repo:'abakuc/unimatrix',ref:'refs/heads/topic',actor:'85080',source},{repo:'abakuc/unimatrix',ref:'refs/heads/main',actor:'other',source}])assert.throws(()=>admit(context,{},'[]'),/authority/);
 assert.throws(()=>admit({repo:'abakuc/unimatrix',ref:'refs/heads/main',actor:'85080',source},{},'[]'),/qualified exact source/);
});

test('finance pins the current controller, coordinator and mandatory registration models',()=>{
 const manifest=readFileSync('proofs/local-verification-manifest.json'),context={repo:'abakuc/unimatrix',ref:'refs/heads/main',actor:'85080',source};
 const proof={candidate:source,control:'782488497f31927a47cc54c504400b37ec2badcf',evaluator:'f01cced84a206cb1085411bfb3b7c5b16690be53',prepare_step_outcome:'success',gate_step_outcome:'success',model_error:null,model_result_status:'checked',model_count:JSON.parse(manifest).length,receipt:{status:'checked',cleanup:'confirmed',network:'none',source_commits:{unimatrix:source},coordinator_sha256:'sha256:ab6d4fe8c6ad99debcc1411aca3bd6f4a0aad9f40a249f07fedced94a7c7f500',evaluator_sha256:'sha256:01052514a188b5915c64f06ef776d47fcd68217c8c3ae872bdf9999ff2f8f126',required_manifest_sha256:'sha256:4f9fef44e63b2b1734e1f0a6881ef77c3fdf0e244efd5d22d72404eef90611e8',manifest_sha256:'sha256:'+createHash('sha256').update(manifest).digest('hex')}};
 assert.doesNotThrow(()=>admit(context,proof,manifest));
 for(const field of Object.keys(proof)){const bad=structuredClone(proof);delete bad[field];assert.throws(()=>admit(context,bad,manifest),undefined,field);}
 for(const field of Object.keys(proof.receipt)){const bad=structuredClone(proof);delete bad.receipt[field];assert.throws(()=>admit(context,bad,manifest),undefined,field);}
 for(const change of [{control:'3533050712600c98f84e9f1be6799d3fdf6cfc61'},{model_count:27},{candidate:'b'.repeat(40)}])assert.throws(()=>admit(context,{...proof,...change},manifest));
 for(const change of [{required_manifest_sha256:'sha256:c45cf5644c9c81d3dc93d962c001887b03a7ccbd3b65bfea02c96ea63a6684f7'},{network:'enabled'},{cleanup:'unknown'},{source_commits:{unimatrix:'b'.repeat(40)}}])assert.throws(()=>admit(context,{...proof,receipt:{...proof.receipt,...change}},manifest));
});
