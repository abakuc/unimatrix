import {inventory,target,bounded} from '../verification/release/public-download.mjs';
import {mkdirSync,writeFileSync} from 'node:fs';
const source='a'.repeat(40),version='0.1.0-alpha.3',cases=[];
const base={schema:'unimatrix.release.v1',source,version,assets:[{name:'ledger.bundle',size:3}]};
const envelope=d=>Buffer.from(JSON.stringify({payload:Buffer.from(JSON.stringify(d)).toString('base64')}));
function check(name,fn,fail=false){let threw=false;try{fn();}catch{threw=true;}if(threw!==fail)throw Error(name);cases.push({name,matched:true});}
for(const v of ['0.1.0-rc.1','0.1.0'])check('accept-channel-'+v,()=>inventory(envelope({...base,version:v}),source,v));
for(const v of ['1.0.0','0.1.0-rc.0','0.1.0-rc.01','0.1.0-beta.1'])check('reject-channel-'+v,()=>inventory(envelope({...base,version:v}),source,v),true);
check('bounded-untrusted-inventory',()=>inventory(envelope(base),source,version));
for(const [name,edit] of [
 ['source',m=>m.source='b'.repeat(40)],['version',m=>m.version='0.1.0-alpha.4'],
 ['traversal',m=>m.assets[0].name='../escape'],['absolute',m=>m.assets[0].name='/escape'],
 ['duplicate',m=>m.assets.push(m.assets[0])],['negative',m=>m.assets[0].size=-1],
 ['oversized',m=>m.assets[0].size=67108865],['fractional',m=>m.assets[0].size=0.5],
 ['count',m=>m.assets=Array(65).fill(m.assets[0])],['empty',m=>m.assets=[]],
 ['total',m=>m.assets=Array.from({length:3},(_,i)=>({name:'asset'+i,size:67108864}))]
]){const m=structuredClone(base);edit(m);check('reject-'+name,()=>inventory(envelope(m),source,version),true);}
for(const u of ['http://github.com/a','https://github.com.evil.test/a','https://u:p@github.com/a','https://github.com:444/a','https://github.com/a#secret'])check('reject-target-'+u,()=>target(u),true);
const url='https://github.com/abakuc/unimatrix/releases/download/v0.1.0-alpha.3/fixture';
async function transport(name,responses,fail=false,limit=3){let threw=false,count=0;try{const got=await bounded(url,limit,async(u,opts)=>{if(opts.redirect!=='manual'||opts.headers.authorization)throw Error('unsafe request');count++;return responses[Math.min(count-1,responses.length-1)]();});if(got.toString()!=='abc')throw Error('wrong result');}catch{threw=true;}if(threw!==fail)throw Error(name);cases.push({name,matched:true});}
await transport('exact-body',[()=>new Response('abc',{headers:{'content-length':'3'}})]);
await transport('bounded-body-without-length',[()=>new Response('abc')]);
await transport('reject-oversized-stream',[()=>new Response('abcd')],true);
await transport('reject-length-limit',[()=>new Response('abc',{headers:{'content-length':'4'}})],true);
await transport('reject-truncation',[()=>new Response('ab',{headers:{'content-length':'3'}})],true);
await transport('reject-http-error',[()=>new Response('abc',{status:503})],true);
await transport('reject-redirect-host',[()=>new Response(null,{status:302,headers:{location:'https://evil.test/'}})],true);
await transport('reject-redirect-limit',[()=>new Response(null,{status:302,headers:{location:url}})],true);
await transport('approved-redirect',[()=>new Response(null,{status:302,headers:{location:'https://release-assets.githubusercontent.com/fixture'}}),()=>new Response('abc')]);
const result={source:process.env.GITHUB_SHA,cases,scope:'bounded public download controls with simulated transport; no signature or mathematical claim'};
mkdirSync('evidence',{recursive:true});writeFileSync('evidence/public-release.json',JSON.stringify(result,null,2)+'\n');console.log('UNIMATRIX_PUBLIC_RELEASE_CONTROLS '+JSON.stringify(result));
