// Complete-closure oracle using the independently authored portable fixture.
import {mkdtempSync,readFileSync,writeFileSync,statSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {resolve,join} from 'node:path';
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
const temp=mkdtempSync(join(tmpdir(),'unimatrix-disclosure-')),binary=resolve('target/release/unimatrix');
const original=resolve('conformance/retrieval.umxb'),parent=readFileSync('conformance/retrieval.expected','utf8').trim();
const cases=[];
// Independently read the public fixture's framed object table, not Rust's inventory.
function fixtureObjects(bytes){
 let at=6;const manifestLength=bytes.readUInt32BE(at);at+=4+manifestLength;
 const count=bytes.readUInt16BE(at);at+=2;const ids=[];
 for(let i=0;i<count;i++){const size=bytes.readUInt16BE(at);at+=2;ids.push(bytes.subarray(at,at+size).toString('utf8'));at+=size;const payload=bytes.readUInt32BE(at);at+=4+payload;}
 if(at!==bytes.length)throw new Error('fixture framing mismatch');return ids;
}
function cli(name,args,exit=0,error=null){
 const r=spawnSync('sudo',['unshare','--net','--','runuser','-u','runner','--',binary,...args],{env:{PATH:'/usr/bin:/bin',LANG:'C.UTF-8'},encoding:'utf8',timeout:30000,maxBuffer:1048576});
 if(r.status!==exit||(error&&JSON.parse(r.stderr).error!==error))throw new Error(`${name}: ${r.status} ${r.stderr}`);
 cases.push({name,exit,expected_result_observed:true,network_disabled:true});return exit===0||exit===5?JSON.parse(r.stdout):null;
}
try {
 const child=join(temp,'child.bundle'),review=join(temp,'review.json');
 const childId=cli('fork',['fork','--offline',original,'--expect',parent,'--name','review fork','--output',child]).package;
 const inventory=cli('inventory',['disclosure','inventory','--offline',child,'--expect',childId,'--output',review]);
 if(inventory.review!=='unreviewed'||inventory.authorisation!=='not_evaluated'||inventory.licensing_rights!=='not_evaluated'||inventory.publication!=='not_performed'||inventory.execution!=='not_performed'||inventory.mathematical!=='not_evaluated')throw new Error('template overstated assurance');
 if((statSync(review).mode&0o777)!==0o600)throw new Error('review not private');
 const initial=readFileSync(review),document=JSON.parse(initial);
 if(document.package!==childId||document.records.some(r=>r.decision!=='unreviewed')||!document.records.some(r=>r.object===parent)||!document.records.some(r=>r.object===childId))throw new Error('unsafe inventory default or omitted root');
 const expectedObjects=[...new Set([...fixtureObjects(readFileSync(original)),parent,childId])].sort();
 if(JSON.stringify(document.records.map(r=>r.object).sort())!==JSON.stringify(expectedObjects))throw new Error('inventory omitted or introduced an object');
 cli('inventory-no-clobber',['disclosure','inventory','--offline',child,'--expect',childId,'--output',review],4,'local_io');
 if(!readFileSync(review).equals(initial))throw new Error('inventory overwritten');
 function check(name,value,exit,finding,error=null){
  const bytes=typeof value==='string'?value:JSON.stringify(value);writeFileSync(review,bytes);
  const out=cli(name,['disclosure','check','--offline',child,'--expect',childId,'--review',review],exit,error);
  if(readFileSync(review,'utf8')!==bytes)throw new Error('review changed');
  if(out&&(out.assessment.finding!==finding||out.authorisation!=='not_evaluated'||out.licensing_rights!=='not_evaluated'||out.publication!=='not_performed'||out.execution!=='not_performed'||out.mathematical!=='not_evaluated'))throw new Error('review scope mismatch');
  return out;
 }
 check('unreviewed-default',document,5,'review_incomplete');
 const cleared=structuredClone(document);for(const r of cleared.records)r.decision='cleared';
 const complete=check('complete-supplied-clearance',cleared,0,'no_restrictions_reported');
 if(complete.assessment.object_count!==document.records.length)throw new Error('wrong count');
 const canonical=Buffer.from(JSON.stringify({package:childId,records:cleared.records.map(({object,decision})=>({object,decision})),schema:'unimatrix.disclosure-review.v1'}));
 const kind=Buffer.from('evidence'),kindLength=Buffer.alloc(2),payloadLength=Buffer.alloc(8);kindLength.writeUInt16BE(kind.length);payloadLength.writeBigUInt64BE(BigInt(canonical.length));
 const reviewId='umx:1:evidence:sha256:'+createHash('sha256').update(Buffer.concat([Buffer.from('unimatrix\0v1\0'),kindLength,kind,payloadLength,canonical])).digest('hex');
 if(complete.assessment.review!==reviewId)throw new Error('canonical review identity mismatch');
 const reordered=JSON.stringify({schema:cleared.schema,records:cleared.records.map(({object,decision})=>({decision,object})),package:childId},null,2);
 if(check('canonical-review-normalization',reordered,0,'no_restrictions_reported').assessment.review!==reviewId)throw new Error('normalization changed identity');
 const restricted=structuredClone(cleared);restricted.records.find(r=>r.object===parent).decision='restricted';
 check('restricted-parent',restricted,5,'restrictions_reported');
 restricted.records.find(r=>r.object===childId).decision='unreviewed';
 const mixed=check('restricted-and-unreviewed',restricted,5,'restrictions_reported');
 if(mixed.assessment.restricted!==1||mixed.assessment.unreviewed!==1)throw new Error('lost decision dimensions');
 check('omitted-parent',{...cleared,records:cleared.records.filter(r=>r.object!==parent)},2,null,'disclosure_closure_mismatch');
 const extra={...cleared,records:[...cleared.records,{object:'umx:1:proof:sha256:'+'0'.repeat(64),decision:'cleared'}].sort((a,b)=>a.object<b.object?-1:1)};
 check('unrelated-object',extra,2,null,'disclosure_closure_mismatch');
 check('duplicate-record',{...cleared,records:[cleared.records[0],...cleared.records]},2,null,'disclosure_records_not_unique_sorted');
 check('stale-parent-review',{...cleared,package:parent},2,null,'disclosure_package_mismatch');
 check('unknown-field',{...cleared,approved:true},2,null,'invalid_disclosure_review');
 check('duplicate-field','{"schema":"x",'+JSON.stringify(cleared).slice(1),2,null,'invalid_disclosure_review');
 const unknown=structuredClone(cleared);unknown.records[0].decision='agent-approved';
 check('unknown-decision',unknown,2,null,'invalid_disclosure_review');
 check('oversized-review',' '.repeat(65537),2,null,'file_limit');
 const result={source:process.env.GITHUB_SHA,scope:'supplied closure coverage only; no publication authority or legal rights',cases};
 writeFileSync('evidence/disclosure.json',JSON.stringify(result,null,2)+'\n');console.log('UNIMATRIX_DISCLOSURE '+JSON.stringify(result));
} finally {rmSync(temp,{recursive:true,force:true});}
