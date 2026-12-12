import {createHash,createPrivateKey,createPublicKey,sign} from 'node:crypto';
const hash=b=>createHash('sha256').update(b).digest();
const id=(kind,bytes)=>{const k=Buffer.from(kind),n=Buffer.alloc(2),s=Buffer.alloc(8);n.writeUInt16BE(k.length);s.writeBigUInt64BE(BigInt(bytes.length));return `umx:1:${kind}:sha256:`+hash(Buffer.concat([Buffer.from('unimatrix\0v1\0'),n,k,s,bytes])).toString('hex');};
const b64=b=>Buffer.from(b).toString('base64');
export function vectors() {
 const cases=[];
 const add=(name,request,expect)=>cases.push({name,input:typeof request==='string'?request:JSON.stringify(request),expect});
 cases.push({name:'invalid-utf8',input:Buffer.from([255]),expect:{status:'rejected',error:'invalid_portable_request'}});
 const kinds=['configuration','dependency','policy','proof','specification','statement','toolchain'];
 const ids=Object.fromEntries(kinds.map(k=>[k,id(k,Buffer.from(k))]));
 const expected={package:id('package',Buffer.from('package')),proof:ids.proof,statement:ids.statement,policy:ids.policy,configuration:ids.configuration,dependencies:ids.dependency,toolchain:ids.toolchain};
 for(const kind of [...kinds,'evidence','subject','package','checkpoint'])add(`identity-${kind}`,{operation:'identity',kind,bytes_base64:b64('é😀'),profile:1},{status:'checked',identity:id(kind,Buffer.from('é😀'))});
 add('oversized-object',{operation:'identity',kind:'proof',bytes_base64:b64(Buffer.alloc(1024*1024+1)),profile:1},{status:'rejected',error:'portable_payload_limit'});
 add('invalid-operation',{operation:'unknown'},{status:'rejected',error:'invalid_portable_request'});
 add('duplicate-operation','{"operation":"identity","operation":"bundle"}',{status:'rejected',error:'invalid_portable_request'});
 add('unsupported-profile',{operation:'identity',kind:'proof',bytes_base64:'',profile:3},{status:'rejected',error:'unsupported_bundle_profile'});
 add('invalid-base64',{operation:'identity',kind:'proof',bytes_base64:'???',profile:1},{status:'rejected',error:'invalid_base64'});
 const manifest={dependencies:[],environment:{configuration:ids.configuration,dependencies:ids.dependency,toolchain:ids.toolchain},evidence:[],licence:{attribution:['Abakuc'],expression:'MIT'},name:'portable fixture',parents:[],policy:ids.policy,proofs:[ids.proof],schema:'unimatrix.package.v1',specifications:[ids.specification],statements:[ids.statement],subjects:[]};
 const mb=Buffer.from(JSON.stringify(manifest)),packageId=id('package',mb);
 const u16=n=>{const b=Buffer.alloc(2);b.writeUInt16BE(n);return b;},u32=n=>{const b=Buffer.alloc(4);b.writeUInt32BE(n);return b;};
 const objects=kinds.map(k=>[ids[k],Buffer.from(k)]).sort((a,b)=>a[0]<b[0]?-1:1);
 const bundle=Buffer.concat([Buffer.from('UMXB\0\x01'),u32(mb.length),mb,u16(objects.length),...objects.flatMap(([key,value])=>[u16(key.length),Buffer.from(key),u32(value.length),value])]);
 add('bundle-valid',{operation:'bundle',bundle_base64:b64(bundle),expected:packageId},{status:'checked',package:packageId});
 add('bundle-wrong-expected',{operation:'bundle',bundle_base64:b64(bundle),expected:expected.package},{status:'rejected',error:'package_mismatch'});
 const tampered=Buffer.from(bundle);tampered[tampered.length-1]^=1;
 add('bundle-tampered',{operation:'bundle',bundle_base64:b64(tampered),expected:packageId},{status:'rejected',error:'object_digest_mismatch'});
 add('bundle-trailing',{operation:'bundle',bundle_base64:b64(Buffer.concat([bundle,Buffer.from([0])])),expected:packageId},{status:'rejected',error:'trailing_bytes'});
 const type='application/vnd.unimatrix.native-lean-replay.v1+json';
 const reports=[1,2,3].map(i=>{
  const key=createPrivateKey({key:Buffer.concat([Buffer.from('302e020100300506032b657004220420','hex'),Buffer.alloc(32,i)]),format:'der',type:'pkcs8'});
  const pub='ed25519:'+createPublicKey(key).export({format:'der',type:'spki'}).subarray(-32).toString('hex');
  const payload=Buffer.from(JSON.stringify({schema:'unimatrix.native-lean-replay.v1',expected,results:{mathematical:'failed'}}));
  const message=Buffer.concat([Buffer.from(`DSSEv1 ${type.length} ${type} ${payload.length} `),payload]);
  return {key:pub,envelope_base64:b64(JSON.stringify({payload:b64(payload),payloadType:type,signatures:[{sig:b64(sign(null,message,key))}]}))};
 });
 add('signature-valid',{operation:'signature',...reports[0],expected},{status:'checked',provenance_signature:'passed'});
 add('signature-wrong-key',{operation:'signature',...reports[0],key:reports[1].key,expected},{status:'rejected',error:'invalid_signature'});
 add('signature-wrong-subject',{operation:'signature',...reports[0],expected:{...expected,package:packageId}},{status:'rejected',error:'report_binding_mismatch'});
 const policy={keys:reports.map((r,i)=>({key:r.key,operator:'operator:'+(i<2?'1':'2').padStart(64,'0'),valid_from:10,valid_until:90})).sort((a,b)=>a.key<b.key?-1:1),minimum_operators:2,revocations:[],schema:'unimatrix.report-provenance-policy.v1',valid_from:5,valid_until:100};
 const policyCase=(name,p,r,at,verdict,count)=>add(name,{operation:'provenance',policy:JSON.stringify(p),reports:JSON.stringify(r),expected,at},{status:'checked',verdict,eligible_operators:count});
 policyCase('two-operators',policy,[reports[0],reports[2]],'20','satisfied',2);
 policyCase('same-operator',policy,[reports[0],reports[1]],'20','threshold_not_met',1);
 policyCase('duplicate-report',policy,[reports[0],reports[0]],'20','threshold_not_met',1);
 policyCase('revoked', {...policy,revocations:[{effective_at:20,key:reports[2].key}]},[reports[0],reports[2]],'20','threshold_not_met',1);
 policyCase('maximum-time',policy,[reports[0]],'18446744073709551615','policy_outside_window',0);
 const leaf=b=>hash(Buffer.concat([Buffer.from([0]),b])),parent=(a,b)=>hash(Buffer.concat([Buffer.from([1]),a,b])),hex=b=>'sha256:'+b.toString('hex');
 const a=leaf(Buffer.from('a')),b=leaf(Buffer.from('b')),c=leaf(Buffer.from('c')),ab=parent(a,b),abc=parent(ab,c);
 add('inclusion-valid',{operation:'inclusion',leaf_base64:b64('b'),index:'1',size:'3',root:hex(abc),path:[hex(a),hex(c)]},{status:'checked',merkle:'passed'});
 add('inclusion-truncated',{operation:'inclusion',leaf_base64:b64('b'),index:'1',size:'3',root:hex(abc),path:[hex(a)]},{status:'rejected',error:'invalid_inclusion'});
 add('inclusion-unsupported-algorithm',{operation:'inclusion',leaf_base64:b64('b'),index:'1',size:'3',root:'sha512:00',path:[]},{status:'rejected',error:'unsupported_merkle_algorithm'});
 add('inclusion-wrong-index',{operation:'inclusion',leaf_base64:b64('a'),index:'3',size:'3',root:hex(abc),path:[]},{status:'rejected',error:'invalid_leaf_index'});
 add('consistency-valid',{operation:'consistency',first_size:'2',second_size:'3',first_root:hex(ab),second_root:hex(abc),path:[hex(c)]},{status:'checked',scope:'append_only_relationship'});
 add('consistency-wrong-root',{operation:'consistency',first_size:'2',second_size:'3',first_root:hex(a),second_root:hex(abc),path:[hex(c)]},{status:'rejected',error:'invalid_consistency'});
 add('consistency-u64-equal',{operation:'consistency',first_size:'18446744073709551615',second_size:'18446744073709551615',first_root:hex(a),second_root:hex(a),path:[]},{status:'checked',scope:'equal_tree',second_size:'18446744073709551615'});
 add('consistency-u64-overflow',{operation:'consistency',first_size:'1',second_size:'18446744073709551616',first_root:hex(a),second_root:hex(a),path:[]},{status:'rejected',error:'invalid_portable_integer'});
 const ckType='application/vnd.unimatrix.checkpoint.v1+json',log='log:'+String(1).padStart(64,'0');
 const ckKey=createPrivateKey({key:Buffer.concat([Buffer.from('302e020100300506032b657004220420','hex'),Buffer.alloc(32,1)]),format:'der',type:'pkcs8'});
 const checkpoint=JSON.stringify({log,root:hex(hash(Buffer.alloc(0))),schema:'unimatrix.checkpoint.v1',size:0});
 function ckEnvelope(payload){const p=Buffer.from(payload);return b64(JSON.stringify({payload:b64(p),payloadType:ckType,signatures:[{sig:b64(sign(null,Buffer.concat([Buffer.from(`DSSEv1 ${ckType.length} ${ckType} ${p.length} `),p]),ckKey))}]}));}
 const ckRequest={operation:'checkpoint',envelope_base64:ckEnvelope(checkpoint),log,key:reports[0].key};
 add('checkpoint-valid',ckRequest,{status:'checked',checkpoint:id('checkpoint',Buffer.from(checkpoint)),provenance_signature:'passed',consistency:'not_evaluated'});
 add('checkpoint-wrong-key',{...ckRequest,key:reports[1].key},{status:'rejected',error:'invalid_signature'});
 add('checkpoint-wrong-log',{...ckRequest,log:'log:'+String(2).padStart(64,'0')},{status:'rejected',error:'checkpoint_log_mismatch'});
 add('checkpoint-wrong-domain',{...ckRequest,envelope_base64:reports[0].envelope_base64},{status:'rejected',error:'unsupported_payload_type'});
 add('checkpoint-noncanonical',{...ckRequest,envelope_base64:ckEnvelope(checkpoint+'\n')},{status:'rejected',error:'noncanonical_checkpoint'});
 add('checkpoint-duplicate-field',{...ckRequest,envelope_base64:ckEnvelope('{"size":0,'+checkpoint.slice(1))},{status:'rejected',error:'invalid_checkpoint'});
 add('checkpoint-invalid-empty-root',{...ckRequest,envelope_base64:ckEnvelope(JSON.stringify({log,root:hex(a),schema:'unimatrix.checkpoint.v1',size:0}))},{status:'rejected',error:'invalid_empty_root'});
 const large=checkpoint.replace('"size":0','"size":18446744073709551615');
 add('checkpoint-u64-size',{...ckRequest,envelope_base64:ckEnvelope(large)},{status:'checked',size:'18446744073709551615'});
 return cases;
}
export function assertExpected(out,expected) {
 if(out.results.mathematical!=='not_evaluated'||out.execution!=='not_performed')throw new Error('portable verification overstated assurance');
 if(out.outcome.status!==expected.status)throw new Error(`unexpected status ${JSON.stringify(out)}`);
 for(const [key,value] of Object.entries(expected)) {
  if(key==='status')continue;
  const actual=out.outcome[key]??out.outcome.result?.[key]??out.outcome.result?.evaluation?.[key];
  if(actual!==value)throw new Error(`expected ${key}=${value}, received ${JSON.stringify(out)}`);
 }
}
