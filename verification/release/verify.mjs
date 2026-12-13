// Independently obtained Node/OpenSSL verifier; no downloads or asset execution.
import {lstatSync,readdirSync,openSync,fstatSync,readSync,closeSync,constants} from 'node:fs';
import {createPublicKey,verify,createHash} from 'node:crypto';
import {join} from 'node:path';
const [envelopePath,keyPath,source,version,directory]=process.argv.slice(2);
if(!directory)throw new Error('usage: verify.mjs ENVELOPE RAW_PUBLIC_KEY EXPECTED_SOURCE EXPECTED_VERSION ASSETS');
const bounded=(path,limit)=>{const fd=openSync(path,constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);try{const st=fstatSync(fd);if(!st.isFile()||st.size>limit)throw new Error('input limit or type');const b=Buffer.alloc(limit+1);let count=0;while(count<b.length){const n=readSync(fd,b,count,b.length-count,null);if(!n)break;count+=n;}if(count>limit)throw new Error('input limit');return b.subarray(0,count);}finally{closeSync(fd);}};
const envelopeBytes=bounded(envelopePath,131072),envelope=JSON.parse(envelopeBytes);
if(!envelopeBytes.equals(Buffer.from(JSON.stringify(envelope))))throw new Error('noncanonical envelope transport');
const type='application/vnd.unimatrix.release.v1+json';
if(envelope.payloadType!==type||!Array.isArray(envelope.signatures)||envelope.signatures.length<1||envelope.signatures.length>16)throw new Error('invalid envelope');
const payload=Buffer.from(envelope.payload,'base64');if(payload.length>65536)throw new Error('manifest limit');
const raw=bounded(keyPath,32);if(raw.length!==32)throw new Error('key length');
const key=createPublicKey({key:Buffer.concat([Buffer.from('302a300506032b6570032100','hex'),raw]),format:'der',type:'spki'});
const pae=Buffer.concat([Buffer.from(`DSSEv1 ${type.length} ${type} ${payload.length} `),payload]);
if(!envelope.signatures.some(s=>verify(null,pae,key,Buffer.from(s.sig,'base64'))))throw new Error('invalid signature');
const d=JSON.parse(payload),token=(s,n)=>typeof s==='string'&&s.length<=n&&/^[A-Za-z0-9][A-Za-z0-9._-]*$/.test(s);
if(d.schema!=='unimatrix.release.v1'||!Array.isArray(d.assets)||d.assets.length<1||d.assets.length>64||!token(d.version,64)||!/^[a-f0-9]{40}$/.test(d.source)||d.source!==source||d.version!==version)throw new Error('release binding');
const roles=['native_linux_x86_64','browser_wasm','source_archive','metadata'];
const assets=d.assets.map(a=>{if(!token(a.name,128)||!roles.includes(a.role)||!/^sha256:[a-f0-9]{64}$/.test(a.sha256)||!Number.isSafeInteger(a.size)||a.size<0||a.size>536870912)throw new Error('invalid asset');return {name:a.name,role:a.role,sha256:a.sha256,size:a.size};});
// Byte equality also rejects unknown/duplicate fields, noncanonical numbers and ordering.
if(!payload.equals(Buffer.from(JSON.stringify({assets,schema:d.schema,source:d.source,version:d.version}))))throw new Error('noncanonical inventory');
if(assets.some((a,i)=>i&&assets[i-1].name>=a.name))throw new Error('asset order');
if(!lstatSync(directory).isDirectory()||JSON.stringify(readdirSync(directory).sort())!==JSON.stringify(assets.map(a=>a.name)))throw new Error('asset set');
for(const a of assets){const fd=openSync(join(directory,a.name),constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);try{const before=fstatSync(fd,{bigint:true});if(!before.isFile()||before.nlink!==1n||before.size!==BigInt(a.size))throw new Error('unsafe asset');const h=createHash('sha256'),b=Buffer.alloc(65536);let count=0;while(count<=a.size){const n=readSync(fd,b,0,Math.min(b.length,a.size-count+1),null);if(!n)break;count+=n;h.update(b.subarray(0,n));}const after=fstatSync(fd,{bigint:true});if(count!==a.size||before.ctimeNs!==after.ctimeNs||before.mtimeNs!==after.mtimeNs||before.size!==after.size||'sha256:'+h.digest('hex')!==a.sha256)throw new Error('asset mismatch');}finally{closeSync(fd);}}
console.log(JSON.stringify({schema:'unimatrix.independent-release-check.v1',source,version,assets:assets.length,signature:'passed',asset_integrity:'passed',build_reproducibility:'not_evaluated',release_authorisation:'not_evaluated',execution:'not_performed'}));
