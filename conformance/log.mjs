import {createHash} from 'node:crypto';
import {mkdtempSync,readFileSync,writeFileSync,rmSync,statSync,existsSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join,resolve} from 'node:path';
import {spawnSync} from 'node:child_process';
const temp=mkdtempSync(join(tmpdir(),'unimatrix-log-')),binary=resolve('target/release/unimatrix'),cases=[];
const hash=b=>createHash('sha256').update(b).digest(),text=b=>'sha256:'+b.toString('hex'),leaf=b=>hash(Buffer.concat([Buffer.from([0]),b])),parent=(a,b)=>hash(Buffer.concat([Buffer.from([1]),a,b]));
const split=n=>2**Math.floor(Math.log2(n-1));
function root(a){if(!a.length)return hash(Buffer.alloc(0));if(a.length===1)return a[0];const k=split(a.length);return parent(root(a.slice(0,k)),root(a.slice(k)));}
function inclusion(a,i){if(a.length===1)return [];const k=split(a.length);return i<k?[...inclusion(a.slice(0,k),i),root(a.slice(k))]:[...inclusion(a.slice(k),i-k),root(a.slice(0,k))];}
function consistency(a,n,known=true){if(n===0)return [];if(n===a.length)return known?[]:[root(a)];const k=split(a.length);return n<=k?[...consistency(a.slice(0,k),n,known),root(a.slice(k))]:[...consistency(a.slice(k),n-k,false),root(a.slice(0,k))];}
function call(name,args,exit=0,error=null){const r=spawnSync('sudo',['unshare','--net','--','runuser','-u','runner','--',binary,...args],{env:{PATH:'/usr/bin:/bin',LANG:'C.UTF-8'},encoding:'utf8',timeout:30000,maxBuffer:65536});if(r.status!==exit||(error&&JSON.parse(r.stderr).error!==error))throw new Error(`${name}: ${r.status} ${r.stderr}`);cases.push({name,exit,expected_result_observed:true,network_disabled:true});return r.stdout?JSON.parse(r.stdout):null;}
try {
 const log='log:'+String(1).padStart(64,'0'),entries=[Buffer.from('package original'),Buffer.from('package fork'),Buffer.from('attestation'),Buffer.from([0,255,1]),Buffer.from('revocation'),Buffer.from('policy'),Buffer.from('contribution')],leaves=entries.map(leaf),snapshot=n=>join(temp,`log-${n}`);
 call('init',['log','init','--log',log,'--output',snapshot(0)]);
 for(let n=0;n<entries.length;n++) {
  const old=readFileSync(snapshot(n));writeFileSync(join(temp,'entry'),entries[n]);
  const out=call(`append-${n}`,['log','append',snapshot(n),'--expect-root',text(root(leaves.slice(0,n))),'--expect-size',String(n),'--entry',join(temp,'entry'),'--output',snapshot(n+1)]);
  if(!readFileSync(snapshot(n)).equals(old)||out.size!==n+1||out.root!==text(root(leaves.slice(0,n+1)))||out.publication!=='not_performed'||out.results.mathematical!=='not_evaluated')throw new Error('append violated root, parent or scope');
  if((statSync(snapshot(n+1)).mode&0o777)!==0o600)throw new Error('snapshot not private');
 }
 const n=entries.length,r=text(root(leaves)),finalBytes=readFileSync(snapshot(n));
 const app=['log','append',snapshot(n),'--expect-root',r,'--expect-size',String(n),'--entry',join(temp,'entry'),'--output',snapshot(n)];
 call('append-no-clobber',app,4,'local_io');
 call('append-wrong-root',['log','append',snapshot(n),'--expect-root',text(root([])),'--expect-size',String(n),'--entry',join(temp,'entry'),'--output',join(temp,'never')],2,'log_parent_mismatch');
 call('append-wrong-size',['log','append',snapshot(n),'--expect-root',r,'--expect-size','0','--entry',join(temp,'entry'),'--output',join(temp,'never')],2,'log_parent_mismatch');
 if(existsSync(join(temp,'never'))||!finalBytes.equals(readFileSync(snapshot(n))))throw new Error('rejected append changed state');
 writeFileSync(join(temp,'truncated'),finalBytes.subarray(0,-1));call('truncated-snapshot',['log','inspect',join(temp,'truncated')],2,'truncated_log_snapshot');
 writeFileSync(join(temp,'trailing'),Buffer.concat([finalBytes,Buffer.from([0])]));call('trailing-snapshot',['log','inspect',join(temp,'trailing')],2,'trailing_log_bytes');
 for(let i=0;i<n;i++) {
  const proof=join(temp,`inclusion-${i}`);call(`generate-inclusion-${i}`,['log','inclusion',snapshot(n),'--index',String(i),'--output',proof]);
  if(JSON.stringify(JSON.parse(readFileSync(proof)))!==JSON.stringify(inclusion(leaves,i).map(text)))throw new Error('Node inclusion oracle mismatch');
  writeFileSync(join(temp,'entry'),entries[i]);call(`verify-inclusion-${i}`,['transparency','inclusion','--leaf',join(temp,'entry'),'--index',String(i),'--size',String(n),'--root',r,'--path',proof]);
 }
 for(let i=0;i<=n;i++) {
  const proof=join(temp,`consistency-${i}`);call(`generate-consistency-${i}`,['log','consistency',snapshot(n),'--first-size',String(i),'--output',proof]);
  if(JSON.stringify(JSON.parse(readFileSync(proof)))!==JSON.stringify(consistency(leaves,i).map(text)))throw new Error('Node consistency oracle mismatch');
  call(`verify-consistency-${i}`,['transparency','consistency','--first-size',String(i),'--second-size',String(n),'--first-root',text(root(leaves.slice(0,i))),'--second-root',r,'--path',proof]);
 }
 call('out-of-range-inclusion',['log','inclusion',snapshot(n),'--index',String(n),'--output',join(temp,'never')],2,'invalid_leaf_index');
 call('out-of-range-prefix',['log','consistency',snapshot(n),'--first-size',String(n+1),'--output',join(temp,'never')],2,'invalid_tree_sizes');
 for(const [name,i] of [['log-key',1],['witness-key',2]])writeFileSync(join(temp,name),Buffer.alloc(32,i),{mode:0o600});
 for(const i of [1,n]) {call(`checkpoint-${i}`,['log','checkpoint',snapshot(i),'--output',join(temp,`checkpoint-${i}`)]);call(`sign-checkpoint-${i}`,['checkpoint','sign',join(temp,`checkpoint-${i}`),'--key',join(temp,'log-key'),'--output',join(temp,`envelope-${i}`)]);}
 call('public-log-key',['export-public-key',join(temp,'log-key'),'--output',join(temp,'log-public')]);
 const first=call('authenticate-first-checkpoint',['checkpoint','verify',join(temp,'envelope-1'),'--log',log,'--public-key',join(temp,'log-public')]);
 const request={previous_envelope_base64:readFileSync(join(temp,'envelope-1')).toString('base64'),next_envelope_base64:readFileSync(join(temp,`envelope-${n}`)).toString('base64'),expected_previous:first.checkpoint,log,key:'ed25519:'+readFileSync(join(temp,'log-public')).toString('hex'),path:JSON.parse(readFileSync(join(temp,'consistency-1')))};
 writeFileSync(join(temp,'witness-request'),JSON.stringify(request));
 call('witness-generated-history',['witness','checkpoint','--request',join(temp,'witness-request'),'--key',join(temp,'witness-key'),'--output',join(temp,'witness')]);
 call('public-witness-key',['export-public-key',join(temp,'witness-key'),'--output',join(temp,'witness-public')]);
 call('verify-generated-witness',['witness','verify',join(temp,'witness'),'--request',join(temp,'witness-request'),'--public-key',join(temp,'witness-public')]);
 const result={source:process.env.GITHUB_SHA,scope:'local immutable snapshots and offline checkpoint/witness composition; no public publication or independent operators',cases,snapshot_base64:finalBytes.toString('base64'),witness_request:request,witness_envelope_base64:readFileSync(join(temp,'witness')).toString('base64')};
 writeFileSync('evidence/local-log.json',JSON.stringify(result,null,2)+'\n');console.log('UNIMATRIX_LOCAL_LOG '+JSON.stringify({...result,snapshot_base64:undefined,witness_request:undefined,witness_envelope_base64:undefined}));
} finally {rmSync(temp,{recursive:true,force:true});}
