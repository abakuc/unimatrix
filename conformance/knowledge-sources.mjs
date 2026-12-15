// Source/package relocation controls; not a mathematical proof or signature check.
import assert from 'node:assert/strict';
import {readFileSync,existsSync} from 'node:fs';
import {createHash} from 'node:crypto';
const root='knowledge/snapshot-convergence/';
const descriptor=JSON.parse(readFileSync(root+'package.json'));
const catalogue=JSON.parse(readFileSync('catalogue/index.json')).proofs.find(p=>p.slug==='snapshot-convergence');
const files=Object.fromEntries(['Snapshot.lean','snapshot.allium','snapshot.initial.json'].map(n=>[n,readFileSync(root+n)]));
const hash=b=>createHash('sha256').update(b).digest('hex');
function validate(d,c,f,slug='snapshot-convergence'){
 assert.equal(d.schema,'unimatrix.knowledge-source.v1');
 assert.equal(d.version,c.version);assert.equal(d.catalogue_slug,c.slug);
 assert.equal(c.source_path,'knowledge/'+slug);
 for(const [a,b] of [['package','package'],['release','release'],['publication_source','source'],['inventory_sha256','inventory_sha256'],['bundle_licence','licence']])assert.equal(d[a],c[b]);
 assert.equal(d.source_licence,'MIT');assert.equal(d.implementation,'not_evaluated');assert.equal(d.specification_mapping,'not_evaluated');
 assert.deepEqual(d.assumptions,c.assumptions);assert.deepEqual(d.theorems,c.theorems);
 assert.deepEqual(d.source_files,c.source_files);assert.deepEqual(Object.keys(d.source_files).sort(),Object.keys(f).sort());
 for(const [name,bytes] of Object.entries(f))assert.equal(hash(bytes),d.source_files[name]);
}
validate(descriptor,catalogue,files);
const cases=[];
for(const change of [
 (d,c,f)=>{f['Snapshot.lean']=Buffer.from('theorem weakened : True := by trivial');},
 (d,c,f)=>{f['snapshot.allium']=Buffer.from('changed specification');},
 (d,c,f)=>{delete f['snapshot.initial.json'];},
 d=>{d.package='umx:1:package:sha256:'+'0'.repeat(64);},
 d=>{d.inventory_sha256='0'.repeat(64);},
 d=>{d.bundle_licence='MIT';},
 d=>{d.assumptions=[];},
 d=>{d.implementation='passed';},
 (d,c)=>{c.source_path='examples/convergence';},
 d=>{d.version='1.0.0';},
]){const d=structuredClone(descriptor),c=structuredClone(catalogue),f={...files};change(d,c,f);assert.throws(()=>validate(d,c,f));cases.push('rejected');}
assert(!existsSync('examples/convergence/Snapshot.lean'));
assert.match(readFileSync('examples/convergence/README.md','utf8'),/knowledge\/snapshot-convergence/);
console.log('UNIMATRIX_KNOWLEDGE_SOURCE_CONTROLS '+JSON.stringify({source:process.env.GITHUB_SHA,package:descriptor.package,negative_controls:cases.length,scope:'source bytes, metadata and compatibility; mathematical reproduction is separate'}));

const financeRoot='knowledge/finance-allocation/';
const fd=JSON.parse(readFileSync(financeRoot+'package.json'));
const fc=JSON.parse(readFileSync('catalogue/index.json')).proofs.find(p=>p.slug==='finance-allocation');
const ff=Object.fromEntries(['Finance.lean','allocation.allium','allocation.initial.json'].map(n=>[n,readFileSync(financeRoot+n)]));
validate(fd,fc,ff,'finance-allocation');
for(const name of Object.keys(ff)){const altered={...ff,[name]:Buffer.from('substituted source')};assert.throws(()=>validate(fd,fc,altered,'finance-allocation'));}
console.log('UNIMATRIX_FINANCE_CATALOGUE_CONTROLS '+JSON.stringify({package:fd.package,negative_controls:3,scope:'published source binding; native consumer replay is separate'}));

for(const family of ['proportional','invoice','commission']){
 const slug='finance-'+family,root='knowledge/'+slug+'/',d=JSON.parse(readFileSync(root+'package.json'));
 const c=JSON.parse(readFileSync('catalogue/index.json')).proofs.find(p=>p.slug===slug);
 const f=Object.fromEntries(['Finance.lean','allocation.allium','allocation.initial.json'].map(n=>[n,readFileSync(root+n)]));
 validate(d,c,f,slug);
 assert.equal(d.package,JSON.parse(readFileSync('knowledge/finance-mathematics/packages.json')).packages[family]);
 for(const name of Object.keys(f))assert.throws(()=>validate(d,c,{...f,[name]:Buffer.from('substituted source')},slug));
 const wrong=structuredClone(d);wrong.theorems=['unrelated'];assert.throws(()=>validate(wrong,c,f,slug));
 console.log('UNIMATRIX_MATHEMATICS_CATALOGUE_CONTROLS '+JSON.stringify({package:d.package,family,negative_controls:4,scope:'published source binding; native consumer replay is separate'}));
}
