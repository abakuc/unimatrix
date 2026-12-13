import {mkdtempSync,writeFileSync,readFileSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {spawnSync} from 'node:child_process';
import {createHash,createPrivateKey,createPublicKey} from 'node:crypto';
const dir='release-candidate',source=process.env.GITHUB_SHA,version='0.1.0-candidate';
const temporary=mkdtempSync(join(tmpdir(),'release-rehearsal-'));
function run(command,args){const r=spawnSync(command,args,{encoding:'utf8',timeout:60000,maxBuffer:1048576});if(r.status!==0)throw new Error(command+': '+r.stderr);return JSON.parse(r.stdout);}
try {
 const seed=Buffer.alloc(32,91),key=createPrivateKey({key:Buffer.concat([Buffer.from('302e020100300506032b657004220420','hex'),seed]),format:'der',type:'pkcs8'});
 writeFileSync(join(temporary,'seed'),seed,{mode:0o600});writeFileSync(dir+'/TEST-ONLY-public-key',createPublicKey(key).export({format:'der',type:'spki'}).subarray(-32));
 run('target/release/unimatrix',['release','sign',dir+'/manifest.json','--key',join(temporary,'seed'),'--output',dir+'/TEST-ONLY-envelope.json']);
 const args=[dir+'/TEST-ONLY-envelope.json','--source',source,'--version',version,'--public-key',dir+'/TEST-ONLY-public-key','--directory',dir+'/assets'];
 const native=run('target/release/unimatrix',['release','verify',...args]);
 const independent=run('node',['verification/release/verify.mjs',dir+'/TEST-ONLY-envelope.json',dir+'/TEST-ONLY-public-key',source,version,dir+'/assets']);
 const wasm=dir+'/assets/unimatrix_wasm_bg.wasm',original=readFileSync(wasm),tampered=Buffer.from(original);tampered[0]^=1;writeFileSync(wasm,tampered);
 const rustFailure=spawnSync('target/release/unimatrix',['release','verify',...args],{encoding:'utf8',timeout:60000});
 const nodeFailure=spawnSync('node',['verification/release/verify.mjs',dir+'/TEST-ONLY-envelope.json',dir+'/TEST-ONLY-public-key',source,version,dir+'/assets'],{encoding:'utf8',timeout:60000});
 writeFileSync(wasm,original);
 if(rustFailure.status!==2||JSON.parse(rustFailure.stderr).error!=='release_asset_digest_mismatch'||nodeFailure.status!==1||!nodeFailure.stderr.includes('asset mismatch'))throw new Error('tampered WASM accepted');
 const result={source,version,native,independent,inventory_sha256:createHash('sha256').update(readFileSync(dir+'/manifest.json')).digest('hex'),tampered_wasm:'rejected_by_both',native_rebuild:'byte_identical_same_runner_two_target_directories',network:'none',signing_identity:'PUBLIC_TEST_KEY_ONLY',release_authorisation:'not_evaluated',independent_operators:0,scope:'candidate packaging rehearsal; not published release or long-term preservation'};
 writeFileSync(dir+'/README.txt','TEST-ONLY SIGNATURE. Not a production release or trusted signing identity.\nSelect verifier and public key independently. See specs/release-delivery.md.\nThe bundle omits the Lean toolchain and does not enable mathematical replay by itself.\n');
 writeFileSync('release-evidence/result.json',JSON.stringify(result,null,2)+'\n');console.log('UNIMATRIX_RELEASE_CANDIDATE '+JSON.stringify(result));
} finally {rmSync(temporary,{recursive:true,force:true});}
