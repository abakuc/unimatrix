// Run only after independent release authentication, in the disposable consumer job.
import {readFileSync,writeFileSync,mkdirSync,chmodSync} from 'node:fs';
import {resolve,join} from 'node:path';
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {isDeepStrictEqual} from 'node:util';
if(process.env.GITHUB_ACTIONS!=='true')throw Error('remote qualification only');
const source=process.env.RELEASE_SOURCE,version=process.env.RELEASE_VERSION;
const historical=process.argv[2]==='historical';
if(process.argv.length>3||(process.argv[2]&&!historical))throw Error('unsupported replay mode');
const root=resolve('public-release'),assets=join(root,'assets'),evidence=resolve('consumer-evidence');
mkdirSync(evidence,{mode:0o700});
const key=Buffer.from(readFileSync('verification/release/production-key.hex','utf8').trim(),'hex');
writeFileSync(join(root,'trusted-key'),key,{flag:'wx',mode:0o600});
const verified=spawnSync('node',['verification/release/verify.mjs',join(root,'release.dsse.json'),join(root,'trusted-key'),source,version,assets],{encoding:'utf8',timeout:120000,maxBuffer:1048576});
if(verified.status!==0)throw Error('independent release authentication failed');
writeFileSync(join(evidence,'release-authentication.json'),verified.stdout);
// Do not import/execute the verifier supplied by the release itself.
const binary=historical?resolve('target/release/unimatrix'):join(assets,'unimatrix-linux-x86_64');if(!historical)chmodSync(binary,0o700);
const releaseArgs=['release','verify',join(root,'release.dsse.json'),'--source',source,'--version',version,'--public-key',join(root,'trusted-key'),'--directory',assets];
function offline(args,expected=0){const r=spawnSync('sudo',['unshare','--net','--','runuser','-u','runner','--',binary,...args],{env:{PATH:'/usr/bin:/bin',LANG:'C.UTF-8'},encoding:'utf8',timeout:120000,maxBuffer:1048576});if(r.status!==expected)throw Error('historical release control failed: '+(r.stderr??'').slice(-1000));return r.stdout;}
offline(releaseArgs);
if(historical){
 const historicalRequest=JSON.parse(readFileSync(join(assets,'ledger-original-request.json')));
 const bundleArgs=['verify','--offline',join(assets,'ledger-original.bundle'),'--expect',historicalRequest.package];offline(bundleArgs);
 const wrong=[...releaseArgs];wrong[wrong.indexOf('--source')+1]='0'.repeat(40);offline(wrong,2);
 const file=join(assets,'ledger-original.bundle'),bytes=readFileSync(file),modified=Buffer.from(bytes);modified[modified.length-1]^=1;
 try{writeFileSync(file,modified);offline(releaseArgs,2);offline(bundleArgs,2);}finally{writeFileSync(file,bytes);}
 offline(releaseArgs);
}
const sandbox=resolve(process.env.BWRAP_PROBE_BIN),installation=resolve(process.env.LEAN_PROBE_BIN,'..');
const sandboxDigest=createHash('sha256').update(readFileSync(sandbox)).digest('hex'),reports=[];
for(const name of ['original','fork']){
 const request=join(assets,`ledger-${name}-request.json`),expected=JSON.parse(readFileSync(request));
 const directory=join(evidence,name);
 const r=spawnSync('sudo',['unshare','--net','--','runuser','-u','runner','--',binary,'verify-lean','--offline',join(assets,`ledger-${name}.bundle`),'--request',request,'--installation',installation,'--sandbox',sandbox,'--sandbox-sha256',sandboxDigest,'--evidence-directory',directory],{env:{PATH:'/usr/bin:/bin',LANG:'C.UTF-8'},encoding:'utf8',timeout:180000,maxBuffer:1048576});
 writeFileSync(join(evidence,name+'.log'),(r.stdout??'')+'\n'+(r.stderr??''));
 console.log('UNIMATRIX_PUBLIC_REPLAY_DIAGNOSTIC '+JSON.stringify({name,exit:r.status,signal:r.signal,launch_error:r.error?.code,excerpt:((r.stdout??'')+'\n'+(r.stderr??'')).slice(-4000)}));
 if(r.status!==0)throw Error('released proof replay failed: '+name);
 const report=JSON.parse(r.stdout),retained=JSON.parse(readFileSync(join(directory,'result.json')));
 if(!isDeepStrictEqual(report,retained)||!isDeepStrictEqual(report.expected,expected)||report.outcome!=='accepted'||report.cached!==false||report.cleanup!=='confirmed'||report.quiescence_before_cleanup!==true||report.execution!=='performed'||report.results.mathematical!=='passed'||report.results.implementation!=='not_evaluated'||report.results.specification!=='not_evaluated')throw Error('consumer report scope');
 reports.push({name,package:expected.package,execution_id:report.execution_id,mathematical:report.results.mathematical,implementation:report.results.implementation,cleanup:report.cleanup,cached:report.cached});
}
if(reports[0].execution_id===reports[1].execution_id)throw Error('reused execution identity');
const authenticated=JSON.parse(Buffer.from(JSON.parse(readFileSync(join(root,'release.dsse.json'))).payload,'base64'));
const result={run:process.env.GITHUB_RUN_ID,attempt:process.env.GITHUB_RUN_ATTEMPT,assets:authenticated.assets.filter(a=>a.name!=='qualification.json'),source,version,coordinator_source:process.env.GITHUB_SHA,reports,download_credentials:'none',replay_network:'none',independent_operators:0,scope:historical?'current verifier against historical signed release and proof packages; not independent operator or full protocol coverage':'fresh public-release consumer reproduction under same operator; not independent operator or production ledger correctness'};
writeFileSync(join(evidence,'result.json'),JSON.stringify(result,null,2)+'\n');console.log((historical?'UNIMATRIX_HISTORICAL_REPLAY ':'UNIMATRIX_PUBLIC_REPLAY ')+JSON.stringify(result));
