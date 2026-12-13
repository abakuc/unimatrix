// Public release transport only. No credentials, extraction or downloaded-code execution.
import {mkdirSync,writeFileSync} from 'node:fs';
import {pathToFileURL} from 'node:url';
const hosts=new Set(['github.com','release-assets.githubusercontent.com']);
export function target(value){const u=new URL(value);if(u.protocol!=='https:'||!hosts.has(u.hostname)||u.port||u.username||u.password||u.hash)throw Error('unsupported release transport');return u.href;}
export async function bounded(url,limit,request=fetch){
 const signal=AbortSignal.timeout(60000);
 for(let hops=0;hops<=3;hops++){
  const r=await request(target(url),{redirect:'manual',signal,headers:{'accept-encoding':'identity'}});
  if([301,302,303,307,308].includes(r.status)){await r.body?.cancel();const location=r.headers.get('location');if(!location)throw Error('missing redirect');url=new URL(location,url).href;continue;}
  if(r.status!==200){await r.body?.cancel();throw Error('public release unavailable');}
  const length=r.headers.get('content-length');
  if(length!==null&&(!/^(0|[1-9][0-9]*)$/.test(length)||Number(length)>limit)){await r.body?.cancel();throw Error('release size limit');}
  if(!r.body)throw Error('missing release body');
  const reader=r.body.getReader(),chunks=[];let size=0;
  try{for(;;){const {done,value}=await reader.read();if(done)break;size+=value.byteLength;if(size>limit)throw Error('release size limit');chunks.push(Buffer.from(value));}}
  finally{await reader.cancel();reader.releaseLock();}
  if(length!==null&&size!==Number(length))throw Error('truncated release');
  return Buffer.concat(chunks,size);
 }
 throw Error('release redirect limit');
}
export function inventory(bytes,source,version){
 if(!/^[a-f0-9]{40}$/.test(source)||!/^0\.1\.0(?:-(?:alpha|rc)\.[1-9][0-9]*)?$/.test(version))throw Error('expected release binding');
 const envelope=JSON.parse(bytes),payload=Buffer.from(envelope.payload,'base64');if(payload.length>65536)throw Error('manifest size');
 const manifest=JSON.parse(payload);
 if(manifest.source!==source||manifest.version!==version||manifest.schema!=='unimatrix.release.v1'||!Array.isArray(manifest.assets)||!manifest.assets.length||manifest.assets.length>64)throw Error('release binding');
 const seen=new Set();let total=0;
 for(const a of manifest.assets){
  if(typeof a.name!=='string'||a.name.length>128||! /^[A-Za-z0-9][A-Za-z0-9._-]*$/.test(a.name)||seen.has(a.name)||!Number.isSafeInteger(a.size)||a.size<0||a.size>64*1024*1024)throw Error('unsafe release asset');
  seen.add(a.name);total+=a.size;
 }
 if(total>128*1024*1024)throw Error('release total limit');
 return manifest; // Unauthenticated. The caller MUST run the independent signature verifier.
}
async function main(){
 if(process.env.GITHUB_ACTIONS!=='true')throw Error('remote qualification only');
 const source=process.env.RELEASE_SOURCE,version=process.env.RELEASE_VERSION;
 if(!/^[a-f0-9]{40}$/.test(source)||!/^0\.1\.0(?:-(?:alpha|rc)\.[1-9][0-9]*)?$/.test(version))throw Error('expected release binding');
 const base=`https://github.com/abakuc/unimatrix/releases/download/v${version}/`;
 const bytes=await bounded(base+'release.dsse.json',131072),manifest=inventory(bytes,source,version);
 mkdirSync('public-release',{mode:0o700});mkdirSync('public-release/assets',{mode:0o700});
 writeFileSync('public-release/release.dsse.json',bytes,{flag:'wx',mode:0o600});
 for(const a of manifest.assets){const data=await bounded(base+encodeURIComponent(a.name),a.size);if(data.length!==a.size)throw Error('release asset size');writeFileSync('public-release/assets/'+a.name,data,{flag:'wx',mode:0o600});}
 console.log('UNIMATRIX_PUBLIC_DOWNLOAD '+JSON.stringify({source,version,files:manifest.assets.length,authentication:'not_performed',credentials:'none'}));
}
if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href)await main();
