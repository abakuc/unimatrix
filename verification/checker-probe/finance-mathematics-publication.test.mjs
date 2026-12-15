import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {mathematicsPackage} from './finance-mathematics-publication.mjs';
test('mathematics publication binds each family to its frozen qualified package',()=>{
 const packages=JSON.parse(readFileSync('knowledge/finance-mathematics/packages.json')).packages;
 for(const [family,id] of Object.entries(packages)){
  assert.equal(mathematicsPackage(family,id),'knowledge-finance-'+family+'-v0.1.0');
  for(const [other,wrong] of Object.entries(packages))if(other!==family)assert.throws(()=>mathematicsPackage(family,wrong));
  assert.throws(()=>mathematicsPackage(family,'umx:1:package:sha256:'+'0'.repeat(64)));
 }
 for(const name of ['../private','__proto__','allocation',''])assert.throws(()=>mathematicsPackage(name,packages.invoice));
});
