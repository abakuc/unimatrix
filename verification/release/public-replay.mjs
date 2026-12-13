// Run only after independent release authentication, in the disposable consumer job.
import {readFileSync,writeFileSync,mkdirSync,chmodSync} from 'node:fs';
import {resolve,join} from 'node:path';
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {isDeepStrictEqual} from 'node:util';
if(process.env.GITHUB_ACTIONS!=='true')throw Error('remote qualification only');
const source=process.env.RELEASE_SOURCE,version=process.env.RELEASE_VERSION;
const root=resolve('public-release'),assets=join(root,'assets'),evidence=resolve('consumer-evidence');
mkdirSync(evidence,{mode:0o700});
const key=Buffer.from(readFileSync('verification/release/production-key.hex','utf8').trim(),'hex');
writeFileSync(join(root,'trusted-key'),key,{flag:'wx',mode:0o600});
const verified=spawnSync('node',['verification/release/verify.mjs',join(root,'release.dsse.json'),join(root,'trusted-key'),source,version,assets],{encoding:'utf8',timeout:120000,maxBuffer:1048576});
if(verified.status!==0)throw Error('independent release authentication failed');
writeFileSync(join(evidence,'release-authentication.json'),verified.stdout);
// Do not import/execute the verifier supplied by the release itself.
const binary=join(assets,'unimatrix-linux-x86_64');chmodSync(binary,0o700);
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
const result={source,version,coordinator_source:process.env.GITHUB_SHA,reports,download_credentials:'none',replay_network:'none',independent_operators:0,scope:'fresh public-release consumer reproduction under same operator; not independent operator or production ledger correctness'};
writeFileSync(join(evidence,'result.json'),JSON.stringify(result,null,2)+'\n');console.log('UNIMATRIX_PUBLIC_REPLAY '+JSON.stringify(result));
