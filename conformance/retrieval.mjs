import {createServer} from 'node:http';
import {spawn} from 'node:child_process';
import {mkdtempSync,readFileSync,writeFileSync,existsSync,rmSync,statSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join,resolve} from 'node:path';
if(!/^[0-9a-f]{40}$/.test(process.env.GITHUB_SHA??''))throw new Error('missing exact source revision');
const binary=resolve('target/release/unimatrix'),temp=mkdtempSync(join(tmpdir(),'unimatrix-retrieval-'));
const bytes=readFileSync('conformance/retrieval.umxb'),expected=readFileSync('conformance/retrieval.expected','utf8').trim(),cases=[];
const mode=process.argv[2],sockets=new Set();let requests=0,redirectTargets=0;
const server=createServer((req,res)=>{
 requests++;if(req.headers.authorization||req.headers.cookie)throw new Error('ambient credential sent');
 res.setHeader('Content-Type','application/octet-stream');
 switch(req.url){
  case '/valid':res.end(bytes);break;
  case '/tamper':{const b=Buffer.from(bytes);b[b.length-1]^=1;res.end(b);break;}
  case '/truncated':res.end(bytes.subarray(0,-1));break;
  case '/declared-large':res.setHeader('Content-Length',16*1024*1024+1);res.end();break;
  case '/stream-large':res.write(Buffer.alloc(16*1024*1024));res.end(Buffer.from([0]));break;
  case '/media':res.setHeader('Content-Type','text/html');res.end(bytes);break;
  case '/duplicate-media':res.setHeader('Content-Type',['application/octet-stream','application/octet-stream']);res.end(bytes);break;
  case '/headers-large':res.setHeader('X-Large','x'.repeat(20*1024));res.end(bytes);break;
  case '/encoding':res.setHeader('Content-Encoding','gzip');res.end(bytes);break;
  case '/redirect':res.writeHead(302,{Location:'/redirect-target'});res.end();break;
  case '/redirect-target':redirectTargets++;res.end(bytes);break;
  case '/missing':res.writeHead(404);res.end();break;
  case '/failed':res.writeHead(503);res.end();break;
  case '/stall':break;
  default:res.writeHead(404);res.end();
 }
});
server.on('connection',socket=>{sockets.add(socket);socket.on('close',()=>sockets.delete(socket));});
async function cli(name,args,exit=0,error){
 const result=await new Promise((resolve,reject)=>{
  const child=spawn(binary,args,{env:{...process.env,HTTP_PROXY:'http://127.0.0.1:1',HTTPS_PROXY:'http://127.0.0.1:1',ALL_PROXY:'http://127.0.0.1:1'},stdio:['ignore','pipe','pipe']});
  let stdout='',stderr='';const timer=setTimeout(()=>{child.kill('SIGKILL');reject(new Error(`${name}: supervisor timeout`));},25000);
  child.stdout.on('data',b=>stdout+=b);child.stderr.on('data',b=>stderr+=b);child.on('error',reject);child.on('close',code=>{clearTimeout(timer);resolve({code,stdout,stderr});});
 });
 if(result.code!==exit||(error&&JSON.parse(result.stderr).error!==error))throw new Error(`${name}: ${JSON.stringify(result)}`);
 cases.push({name,exit:result.code,expected_result_observed:true});return result.stdout?JSON.parse(result.stdout):null;
}
try {
 if(mode==='loopback'){
  await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));const base=`http://127.0.0.1:${server.address().port}`;
  const fetchArgs=(route,output,id=expected)=>['fetch',id,'--url',base+route,'--output',output,'--allow-loopback-http'];
  const output=join(temp,'valid');const report=await cli('valid',fetchArgs('/valid',output));
  if(report.results.mathematical!=='not_evaluated'||!readFileSync(output).equals(bytes)||(statSync(output).mode&0o777)!==0o600)throw new Error('retrieval changed bytes, privacy or assurance');
  await cli('offline-revalidation',['verify','--offline',output,'--expect',expected]);
  await cli('no-clobber',fetchArgs('/valid',output),4,'local_io');
  if(!readFileSync(output).equals(bytes))throw new Error('existing output changed');
  for(const [route,exit,error] of [['/tamper',2,'object_digest_mismatch'],['/truncated',2,'truncated_bundle'],['/declared-large',2,'bundle_limit'],['/stream-large',2,'bundle_limit'],['/media',2,'unsupported_bundle_media_type'],['/encoding',2,'unsupported_content_encoding'],['/duplicate-media',2,'ambiguous_response_headers'],['/headers-large',4,'retrieval_transport_failure'],['/redirect',4,'retrieval_http_failure'],['/missing',4,'remote_object_unavailable'],['/failed',4,'retrieval_http_failure'],['/stall',4,'retrieval_transport_failure']]){
   const out=join(temp,route.slice(1));await cli(route.slice(1),fetchArgs(route,out),exit,error);if(existsSync(out))throw new Error('failed retrieval created output');
  }
  const wrong=expected.slice(0,-1)+(expected.endsWith('0')?'1':'0');await cli('wrong-identity',fetchArgs('/valid',join(temp,'wrong'),wrong),2,'package_mismatch');
  const count=requests;
  for(const url of [base+'/valid','http://localhost/valid','http://192.0.2.1/a','https://user:secret@example.com/a','https://example.com/a?q=x','https://example.com/a#fragment']){
   await cli('rejected-target',['fetch',expected,'--url',url,'--output',join(temp,'invalid')],2,'invalid_retrieval_target');
  }
  if(requests!==count||redirectTargets!==0||existsSync(join(temp,'invalid'))||existsSync(join(temp,'wrong')))throw new Error('rejected target caused effects');
 }else if(mode==='https'){
  const revision=process.env.RETRIEVAL_FIXTURE_REVISION;if(!/^[0-9a-f]{40}$/.test(revision??''))throw new Error('missing immutable fixture revision');
  const output=join(temp,'https');const report=await cli('public-https-fixture',['fetch',expected,'--url',`https://raw.githubusercontent.com/abakuc/unimatrix/${revision}/conformance/retrieval.umxb`,'--output',output]);
  if(report.package!==expected||!readFileSync(output).equals(bytes))throw new Error('HTTPS fixture mismatch');
  await cli('https-offline-revalidation',['verify','--offline',output,'--expect',expected]);
 }else throw new Error('expected loopback or https mode');
 const result={source:process.env.GITHUB_SHA,mode,scope:'explicit retrieval and integrity only; no mathematical verification or publication',cases};writeFileSync(`evidence/retrieval-${mode}.json`,JSON.stringify(result,null,2)+'\n');console.log('UNIMATRIX_RETRIEVAL '+JSON.stringify(result));
}finally{for(const socket of sockets)socket.destroy();await new Promise(resolve=>server.close(resolve));rmSync(temp,{recursive:true,force:true});}
