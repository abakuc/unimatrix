import {mkdtempSync,writeFileSync,readFileSync,mkdirSync,copyFileSync,unlinkSync,symlinkSync,linkSync,statSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join,resolve} from 'node:path';
import {spawnSync} from 'node:child_process';
import {createHash,createPrivateKey,createPublicKey,sign,verify} from 'node:crypto';
const cli=resolve('target/release/unimatrix'),root=mkdtempSync(join(tmpdir(),'unimatrix-release-')),assets=join(root,'assets');mkdirSync(assets);
const seed=Buffer.alloc(32,37),wrongSeed=Buffer.alloc(32,38),keyOf=s=>createPrivateKey({key:Buffer.concat([Buffer.from('302e020100300506032b657004220420','hex'),s]),format:'der',type:'pkcs8'}),privateKey=keyOf(seed),publicKey=createPublicKey(privateKey);
writeFileSync(join(root,'seed'),seed,{mode:0o600});writeFileSync(join(root,'key'),publicKey.export({format:'der',type:'spki'}).subarray(-32));writeFileSync(join(root,'wrong-key'),createPublicKey(keyOf(wrongSeed)).export({format:'der',type:'spki'}).subarray(-32));
const hash=b=>createHash('sha256').update(b).digest('hex'),source='a'.repeat(40),version='0.1.0-test',payloadType='application/vnd.unimatrix.release.v1+json';
const content=Buffer.from('test artifact, not an executable'),doc={assets:[{name:'artifact.bin',role:'metadata',sha256:'sha256:'+hash(content),size:content.length}],schema:'unimatrix.release.v1',source,version};
writeFileSync(join(assets,'artifact.bin'),content);writeFileSync(join(root,'manifest'),JSON.stringify(doc,null,2));
const cases=[];
function run(name,args,code=0,error){const r=spawnSync(cli,args,{encoding:'utf8',timeout:15000});if(r.error||r.status!==code)throw new Error(name+': '+JSON.stringify({status:r.status,stdout:r.stdout,stderr:r.stderr}));const result=JSON.parse((r.status===0?r.stdout:r.stderr).trim());if(error&&result.error!==error)throw new Error(name+': '+JSON.stringify(result));cases.push({name,matched:true});return result;}
const check=(envelope='signed',key='key',src=source,ver=version)=>['release','verify',join(root,envelope),'--source',src,'--version',ver,'--public-key',join(root,key),'--directory',assets];
run('sign-private-inventory',['release','sign',join(root,'manifest'),'--key',join(root,'seed'),'--output',join(root,'signed')]);
if((statSync(join(root,'signed')).mode&0o777)!==0o600)throw new Error('unsafe signature output');
const signed=JSON.parse(readFileSync(join(root,'signed'))),payload=Buffer.from(signed.payload,'base64');
if(!payload.equals(Buffer.from(JSON.stringify(doc))))throw new Error('canonical bytes mismatch');
const pae=p=>Buffer.concat([Buffer.from(`DSSEv1 ${payloadType.length} ${payloadType} ${p.length} `),p]);
if(!verify(null,pae(payload),publicKey,Buffer.from(signed.signatures[0].sig,'base64')))throw new Error('Node rejected Rust signature');cases.push({name:'independent-node-verifies-rust-signature',matched:true});
function external(name,p){writeFileSync(join(root,name),JSON.stringify({payload:p.toString('base64'),payloadType,signatures:[{sig:sign(null,pae(p),privateKey).toString('base64')}]}));}
external('node',payload);const checked=run('rust-verifies-node-and-files',check('node'));
for(const [key,value] of Object.entries({asset_integrity:'passed',provenance_signature:'passed',release_authorisation:'not_evaluated',build_reproducibility:'not_evaluated',mathematical:'not_evaluated',execution:'not_performed'}))if(checked[key]!==value)throw new Error('overstated '+key);
run('wrong-key',check('signed','wrong-key'),2,'invalid_signature');run('wrong-source',check('signed','key','b'.repeat(40)),2,'release_binding_mismatch');run('wrong-version',check('signed','key',source,'0.2.0'),2,'release_binding_mismatch');
writeFileSync(join(assets,'artifact.bin'),Buffer.alloc(content.length));run('modified-asset',check(),2,'release_asset_digest_mismatch');writeFileSync(join(assets,'artifact.bin'),content);
writeFileSync(join(assets,'extra'),'x');run('extra-asset',check(),2,'release_asset_set_mismatch');unlinkSync(join(assets,'extra'));
unlinkSync(join(assets,'artifact.bin'));run('missing-asset',check(),2,'release_asset_set_mismatch');writeFileSync(join(root,'original'),content);symlinkSync(join(root,'original'),join(assets,'artifact.bin'));run('symlink-asset',check(),4);unlinkSync(join(assets,'artifact.bin'));linkSync(join(root,'original'),join(assets,'artifact.bin'));run('hardlinked-asset',check(),2,'unsafe_release_asset');unlinkSync(join(assets,'artifact.bin'));copyFileSync(join(root,'original'),join(assets,'artifact.bin'));
external('noncanonical',Buffer.concat([payload,Buffer.from('\n')]));run('noncanonical-signed-manifest',check('noncanonical'),2,'noncanonical_release_manifest');
for(const [name,mutation,error] of [
 ['traversal',d=>d.assets[0].name='../escape','invalid_release_asset'],
 ['oversize',d=>d.assets[0].size=536870913,'invalid_release_asset'],
 ['duplicate-assets',d=>d.assets.push({...d.assets[0]}),'release_assets_not_unique_sorted'],
 ['unsupported-role',d=>d.assets[0].role='execute','invalid_release_manifest'],
 ['unsupported-digest',d=>d.assets[0].sha256='sha512:'+hash(content),'invalid_release_digest'],
 ['unknown-field',d=>d.approved=true,'invalid_release_manifest']]){const d=structuredClone(doc);mutation(d);external(name,Buffer.from(JSON.stringify(d)));run(name,check(name),2,error);}
external('duplicate-field',Buffer.from('{"source":"'+source+'",'+JSON.stringify(doc).slice(1)));run('duplicate-field',check('duplicate-field'),2,'invalid_release_manifest');
const changed={...signed,payload:Buffer.from('changed').toString('base64')};writeFileSync(join(root,'tampered'),JSON.stringify(changed));run('tampered-signed-payload',check('tampered'),2,'invalid_signature');
writeFileSync(join(root,'wrong-domain'),JSON.stringify({...signed,payloadType:'application/vnd.unimatrix.checkpoint.v1+json'}));run('cross-domain',check('wrong-domain'),2,'unsupported_payload_type');
run('no-clobber',['release','sign',join(root,'manifest'),'--key',join(root,'seed'),'--output',join(root,'signed')],4);
const result={source:process.env.GITHUB_SHA,cases,scope:'test-key inventory signatures and exact asset bytes; no release authorisation or reproduced build'};mkdirSync('evidence',{recursive:true});writeFileSync('evidence/release.json',JSON.stringify(result,null,2)+'\n');console.log('UNIMATRIX_RELEASE '+JSON.stringify(result));
