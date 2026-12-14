import test from 'node:test';
import assert from 'node:assert/strict';
import {filenames,inventory} from './finance-publication.mjs';
import {admit} from './convergence-publication.mjs';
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
