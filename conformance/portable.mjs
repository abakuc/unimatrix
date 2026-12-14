import {spawnSync,spawn} from 'node:child_process';
import {readFileSync,writeFileSync,mkdtempSync,rmSync} from 'node:fs';
import {createServer} from 'node:http';
import {tmpdir} from 'node:os';
import {join,resolve} from 'node:path';
import {createHash} from 'node:crypto';
import {vectors,assertExpected} from './portable-vectors.mjs';
import init,{verify,managed_registration} from '../portable/pkg/unimatrix_wasm.js';
if(!/^[0-9a-f]{40}$/.test(process.env.GITHUB_SHA??''))throw new Error('exact source revision missing');
const wasm=readFileSync('portable/pkg/unimatrix_wasm_bg.wasm');
await init({module_or_path:wasm});
const cases=[];
for(const vector of vectors()) {
 const r=spawnSync(resolve('target/release/examples/portable'),[],{input:vector.input,encoding:'utf8',timeout:30000,maxBuffer:65536});
 if(r.status!==0)throw new Error(`native ${vector.name}: ${r.stderr}`);
 const expected=r.stdout.trim();assertExpected(JSON.parse(expected),vector.expect);
 const actual=verify(Buffer.from(vector.input));
 if(actual!==expected)throw new Error(`Node WASM differs from native: ${vector.name}`);
 cases.push({name:vector.name,input_base64:Buffer.from(vector.input).toString('base64'),expected});
}
const managed = await import('./managed-registration-vectors.mjs');
managed.exercise((name,input,ok)=>{
 const r=spawnSync(resolve('target/release/examples/portable'),['--managed'],{input,encoding:'utf8',timeout:30000,maxBuffer:8388608});
 if(r.status!==0)throw Error('native managed '+name);
 const expected=r.stdout.trim();
 if(JSON.parse(expected).ok!==ok||managed_registration(Buffer.from(input))!==expected)throw Error('managed conformance '+name);
 cases.push({name:'managed-'+name,managed:true,input_base64:Buffer.from(input).toString('base64'),expected});
 return JSON.parse(expected);
});
writeFileSync('portable/vectors.json',JSON.stringify(cases,null,2)+'\n');
const html='<!doctype html><meta charset="utf-8"><title>Unimatrix conformance rig</title><pre id="result">pending</pre><script type="module" src="/test.mjs"></script>';
const script=`import init,{verify,managed_registration} from '/pkg/unimatrix_wasm.js';
try {
 await init();const cases=await (await fetch('/vectors.json')).json();
 const results=[];
 for(const c of cases){const bytes=Uint8Array.from(atob(c.input_base64),x=>x.charCodeAt(0));if(bytes.byteLength>24*1024*1024)throw new Error('input limit');if((c.managed?managed_registration(bytes):verify(bytes))!==c.expected)throw new Error('browser mismatch '+c.name);results.push({name:c.name,matched:true});}
 document.getElementById('result').textContent=JSON.stringify({status:'passed',cases:results});
} catch(e){document.getElementById('result').textContent=JSON.stringify({status:'failed',error:String(e)});}`;
const resources=new Map([
 ['/',{type:'text/html',body:html}],['/test.mjs',{type:'text/javascript',body:script}],
 ['/vectors.json',{type:'application/json',body:JSON.stringify(cases)}],
 ['/pkg/unimatrix_wasm.js',{type:'text/javascript',body:readFileSync('portable/pkg/unimatrix_wasm.js')}],
 ['/pkg/unimatrix_wasm_bg.wasm',{type:'application/wasm',body:wasm}]
]);
const server=createServer((req,res)=>{const value=resources.get(req.url);if(!value){res.writeHead(404);res.end();return;}res.writeHead(200,{'Content-Type':value.type,'Cache-Control':'no-store','Content-Security-Policy':"default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'self'"});res.end(value.body);});
await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
const profile=mkdtempSync(join(tmpdir(),'unimatrix-browser-'));
try {
 const args=['--headless=new','--disable-gpu','--disable-dev-shm-usage','--disable-background-networking','--disable-component-update','--disable-extensions','--no-first-run','--no-default-browser-check','--no-proxy-server',`--user-data-dir=${profile}`,'--dump-dom','--virtual-time-budget=10000',`http://127.0.0.1:${server.address().port}/`];
 const result=await new Promise((resolve,reject)=>{
  const child=spawn('google-chrome',args,{stdio:['ignore','pipe','pipe']});let stdout='',stderr='';
  const timer=setTimeout(()=>{child.kill('SIGKILL');reject(new Error('browser timeout'));},60000);
  child.stdout.on('data',b=>{stdout+=b;if(stdout.length>1048576)child.kill('SIGKILL');});
  child.stderr.on('data',b=>{stderr=(stderr+b).slice(-65536);});
  child.on('error',e=>{clearTimeout(timer);reject(e);});child.on('close',code=>{clearTimeout(timer);resolve({code,stdout,stderr});});
 });
 writeFileSync('evidence/browser.stderr',result.stderr);writeFileSync('evidence/browser.html',result.stdout);
 if(result.code!==0)throw new Error(`browser exited ${result.code}: ${result.stderr.slice(-2000)}`);
 const match=result.stdout.match(/<pre id="result">([\s\S]*?)<\/pre>/);
 if(!match)throw new Error('browser result absent');
 const observed=JSON.parse(match[1].replaceAll('&lt;','<').replaceAll('&gt;','>').replaceAll('&amp;','&'));
 if(observed.status!=='passed'||observed.cases.length!==cases.length)throw new Error(`browser did not pass: ${JSON.stringify(observed)}`);
 const summary={source:process.env.GITHUB_SHA,schema:1,scope:'native Node-WASM Chrome deterministic conformance; no browser mathematics or independent operator',network:'loopback-only namespace',wasm_sha256:createHash('sha256').update(wasm).digest('hex'),cases:observed.cases};
 writeFileSync('evidence/portable.json',JSON.stringify(summary,null,2)+'\n');console.log('UNIMATRIX_PORTABLE '+JSON.stringify(summary));
} finally {await new Promise(resolve=>server.close(resolve));rmSync(profile,{recursive:true,force:true});}
