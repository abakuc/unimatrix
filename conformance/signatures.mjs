// Independent OpenSSL/Node and Go checks. The seed is a public RFC 8032 fixture.
import {createPrivateKey,createPublicKey,sign,verify,createHash} from 'node:crypto';
import {mkdtempSync,writeFileSync,readFileSync,chmodSync,rmSync,symlinkSync,linkSync,statSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {resolve,join} from 'node:path';
import {spawnSync} from 'node:child_process';
const temp=mkdtempSync(join(tmpdir(),'unimatrix-signature-')),binary=resolve('target/release/unimatrix');
const type='application/vnd.unimatrix.native-lean-replay.v1+json';
const identity=(kind,bytes)=>{const k=Buffer.from(kind),n=Buffer.alloc(2),s=Buffer.alloc(8);n.writeUInt16BE(k.length);s.writeBigUInt64BE(BigInt(bytes.length));return `umx:1:${kind}:sha256:`+createHash('sha256').update(Buffer.from('unimatrix\0v1\0')).update(n).update(k).update(s).update(bytes).digest('hex');};
const expected=Object.fromEntries(['package','proof','statement','policy','configuration','dependencies','toolchain'].map(k=>[k,identity(k==='dependencies'?'dependency':k,Buffer.from(k))]));
const report=Buffer.from(JSON.stringify({schema:'unimatrix.native-lean-replay.v1',expected,results:{mathematical:'supplied_test_claim'},unicode:'é'},null,2)+'\n');
const pae=(t,p)=>Buffer.concat([Buffer.from(`DSSEv1 ${Buffer.byteLength(t)} ${t} ${p.length} `),p]);
const seed=Buffer.from('9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60','hex');
const key=createPrivateKey({key:Buffer.concat([Buffer.from('302e020100300506032b657004220420','hex'),seed]),format:'der',type:'pkcs8'});
const publicKey=createPublicKey(key),publicBytes=publicKey.export({format:'der',type:'spki'}).subarray(-32);
const cases=[];
function call(name,args,exit=0,error=null) {
  const r=spawnSync('sudo',['unshare','--net','--','runuser','-u','runner','--',binary,...args],{env:{PATH:'/usr/bin:/bin',LANG:'C.UTF-8'},encoding:'utf8',maxBuffer:65536,timeout:30000});
  if(r.status!==exit || (error && JSON.parse(r.stderr).error!==error))throw new Error(`${name}: ${r.status} ${r.stderr}`);
  if(r.stdout.includes(seed.toString('hex')))throw new Error('secret seed printed');
  cases.push({name,exit,expected_result_observed:true,network_disabled:true});return r;
}
try {
  writeFileSync(join(temp,'seed'),seed,{mode:0o600});writeFileSync(join(temp,'report'),report);writeFileSync(join(temp,'request'),JSON.stringify(expected));
  const nodeDir=join(temp,'node'),nodeDir2=join(temp,'node-two');
  const generated=JSON.parse(call('node-init',['node','init','--directory',nodeDir]).stdout);
  call('node-init-no-clobber',['node','init','--directory',nodeDir],4,'local_io');
  call('second-node-init',['node','init','--directory',nodeDir2]);
  const generatedSeed=readFileSync(join(nodeDir,'signing-seed'));
  const generatedPublic=readFileSync(join(nodeDir,'public-key'));
  if(generatedSeed.length!==32||generatedPublic.length!==32||generatedPublic.equals(readFileSync(join(nodeDir2,'public-key'))))throw new Error('identity generation dimensions or distinct samples failed');
  if((statSync(nodeDir).mode&0o777)!==0o700||['signing-seed','public-key','identity.json'].some(f=>(statSync(join(nodeDir,f)).mode&0o777)!==0o600))throw new Error('identity files are not private');
  const independentKey=createPrivateKey({key:Buffer.concat([Buffer.from('302e020100300506032b657004220420','hex'),generatedSeed]),format:'der',type:'pkcs8'});
  if(!createPublicKey(independentKey).export({format:'der',type:'spki'}).subarray(-32).equals(generatedPublic))throw new Error('generated key binding mismatch');
  if(generated.fingerprint!==`ed25519:sha256:${createHash('sha256').update(generatedPublic).digest('hex')}`||generated.operator_independence!=='not_established'||generated.services_started!==false)throw new Error('key identity overstated operator authority');
  const generatedEnvelope=join(temp,'generated-envelope');
  call('generated-key-sign',['sign-report',join(temp,'report'),'--request',join(temp,'request'),'--key',join(nodeDir,'signing-seed'),'--output',generatedEnvelope]);
  const generatedSigned=JSON.parse(readFileSync(generatedEnvelope));
  if(!verify(null,pae(type,Buffer.from(generatedSigned.payload,'base64')),createPublicKey(independentKey),Buffer.from(generatedSigned.signatures[0].sig,'base64')))throw new Error('independent verifier rejected generated identity signature');
  call('generated-key-verify',['verify-report',generatedEnvelope,'--request',join(temp,'request'),'--public-key',join(nodeDir,'public-key')]);
  generatedSeed.fill(0);
  call('export-public',['export-public-key',join(temp,'seed'),'--output',join(temp,'public')]);
  if(!readFileSync(join(temp,'public')).equals(publicBytes))throw new Error('independent public key mismatch');
  const signArgs=['sign-report',join(temp,'report'),'--request',join(temp,'request'),'--key',join(temp,'seed'),'--output',join(temp,'envelope')];
  call('rust-sign',signArgs);call('no-clobber',signArgs,4,'local_io');
  const encoded=JSON.parse(readFileSync(join(temp,'envelope')));
  const payload=Buffer.from(encoded.payload,'base64'),signature=Buffer.from(encoded.signatures[0].sig,'base64');
  if(!payload.equals(report) || !verify(null,pae(type,payload),publicKey,signature))throw new Error('Node rejected Rust signature');
  const go=spawnSync('go',['run','conformance/signatures.go',join(temp,'envelope'),join(temp,'public')],{encoding:'utf8',maxBuffer:65536,timeout:60000});
  if(go.status!==0)throw new Error(`Go rejected Rust signature: ${go.stderr}`);
  cases.push({name:'node-and-go-verify-rust',expected_result_observed:true});
  function verifyCase(name,value,exit=0,error=null) {
    writeFileSync(join(temp,'incoming'),typeof value==='string'?value:JSON.stringify(value));
    const r=call(name,['verify-report',join(temp,'incoming'),'--request',join(temp,'request'),'--public-key',join(temp,'public')],exit,error);
    if(exit===0) {
      const out=JSON.parse(r.stdout);
      if(out.provenance_signature!=='passed'||out.execution!=='not_performed'||out.results.mathematical!=='not_evaluated'||out.report_sha256!==createHash('sha256').update(report).digest('hex'))throw new Error('signature conflated with truth');
    }
  }
  verifyCase('rust-verify-own',encoded);
  const nodeSig=sign(null,pae(type,report),key);
  for(const encoding of ['base64','base64url']) {
    const envelope={payloadType:type,payload:report.toString(encoding),signatures:[{keyid:'ignored untrusted hint',sig:nodeSig.toString(encoding)}],extension:{ignored:true}};
    verifyCase(`node-sign-${encoding}`,envelope);
  }
  verifyCase('changed-payload',{...encoded,payload:Buffer.from('changed').toString('base64')},2,'invalid_signature');
  verifyCase('changed-type',{...encoded,payloadType:'application/json'},2,'unsupported_payload_type');
  verifyCase('changed-signature',{...encoded,signatures:[{sig:Buffer.alloc(64).toString('base64')}]},2,'invalid_signature');
  verifyCase('duplicate-payload','{"payload":"",'+JSON.stringify(encoded).slice(1),2,'invalid_envelope');
  for(const field of Object.keys(expected)) {
    writeFileSync(join(temp,'request'),JSON.stringify({...expected,[field]:identity(field==='dependencies'?'dependency':field,Buffer.from('different'))}));
    verifyCase(`wrong-${field}`,encoded,2,'report_binding_mismatch');
  }
  writeFileSync(join(temp,'request'),JSON.stringify(expected));
  const weak=Buffer.alloc(32);weak[0]=1;writeFileSync(join(temp,'public'),weak);
  verifyCase('weak-public-key',encoded,2,'weak_public_key');writeFileSync(join(temp,'public'),publicBytes);
  chmodSync(join(temp,'seed'),0o644);
  call('public-secret-file',signArgs,2,'unsafe_signing_key_file');chmodSync(join(temp,'seed'),0o600);
  symlinkSync('seed',join(temp,'seed-link'));
  call('symlink-secret',['export-public-key',join(temp,'seed-link'),'--output',join(temp,'unused')],4,'local_io');
  linkSync(join(temp,'seed'),join(temp,'seed-hardlink'));
  call('hardlinked-secret',['export-public-key',join(temp,'seed'),'--output',join(temp,'unused')],2,'unsafe_signing_key_file');
  const log='log:'+String(1).padStart(64,'0');
  const checkpoint=Buffer.from(JSON.stringify({log,root:'sha256:'+createHash('sha256').update(Buffer.alloc(0)).digest('hex'),schema:'unimatrix.checkpoint.v1',size:0}));
  writeFileSync(join(temp,'checkpoint'),checkpoint);
  const checkpointEnvelope=join(temp,'checkpoint-envelope');
  // The original seed now has a hard link; use a separate private public-fixture file.
  writeFileSync(join(temp,'checkpoint-seed'),seed,{mode:0o600});
  const ckSign=['checkpoint','sign',join(temp,'checkpoint'),'--key',join(temp,'checkpoint-seed'),'--output',checkpointEnvelope];
  const signedCheckpoint=JSON.parse(call('checkpoint-sign',ckSign).stdout);
  if(signedCheckpoint.checkpoint!==identity('checkpoint',checkpoint))throw new Error('checkpoint canonical identity mismatch');
  call('checkpoint-no-clobber',ckSign,4,'local_io');
  const ck=JSON.parse(readFileSync(checkpointEnvelope));const ckType='application/vnd.unimatrix.checkpoint.v1+json';
  if(!verify(null,pae(ckType,Buffer.from(ck.payload,'base64')),publicKey,Buffer.from(ck.signatures[0].sig,'base64')))throw new Error('Node rejected Rust checkpoint signature');
  const checked=JSON.parse(call('checkpoint-verify',['checkpoint','verify',checkpointEnvelope,'--log',log,'--public-key',join(temp,'public')]).stdout);
  if(checked.consistency!=='not_evaluated'||checked.results.mathematical!=='not_evaluated'||checked.checkpoint!==signedCheckpoint.checkpoint)throw new Error('checkpoint overstates assurance');
  call('checkpoint-wrong-log',['checkpoint','verify',checkpointEnvelope,'--log','log:'+String(2).padStart(64,'0'),'--public-key',join(temp,'public')],2,'checkpoint_log_mismatch');
  call('report-not-checkpoint',['checkpoint','verify',join(temp,'envelope'),'--log',log,'--public-key',join(temp,'public')],2,'unsupported_payload_type');
  verifyCase('checkpoint-not-report',ck,2,'unsupported_payload_type');
  const result={scope:'signature and binding conformance, not mathematical verification',source:process.env.GITHUB_SHA,cases};
  writeFileSync('evidence/signatures.json',JSON.stringify(result,null,2)+'\n');console.log('UNIMATRIX_SIGNATURES '+JSON.stringify(result));
} finally {seed.fill(0);rmSync(temp,{recursive:true,force:true});}
