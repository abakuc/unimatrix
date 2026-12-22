// Invoke the native adapter itself, not a received research verdict.
import {spawnSync} from 'node:child_process';
import {readFileSync,writeFileSync,existsSync} from 'node:fs';
import {resolve,join} from 'node:path';
import {createHash} from 'node:crypto';
if(process.env.GITHUB_ACTIONS!=='true')throw new Error('remote qualification only');
const root=resolve('research-evidence'),binary=resolve('target/release/unimatrix');
const installation=resolve(process.env.LEAN_PROBE_BIN,'..'),sandbox=resolve(process.env.BWRAP_PROBE_BIN);
const digest=createHash('sha256').update(readFileSync(sandbox)).digest('hex');
const results=[];
function packet(name) {
  if(name==='valid')return {bundle:join(root,'installation-upstream.bundle'),request:join(root,'installation-upstream-request.json')};
  const proof=readFileSync(join(root,`offline-${name}`,'solution.export'));
  const proofFile=join(root,`native-${name}.export`);writeFileSync(proofFile,proof);
  const id=spawnSync(binary,['id','--profile','2','proof',proofFile],{encoding:'utf8'});
  if(id.status!==0)throw new Error('proof identity failed');
  const proofId=id.stdout.trim();writeFileSync(join(root,'transport-objects',`proof-${proofId.split(':').at(-1)}`),proof);
  const manifest=JSON.parse(readFileSync(join(root,'installation-upstream-manifest.json')));manifest.proofs=[proofId];
  const path=join(root,`native-${name}-manifest.json`);writeFileSync(path,JSON.stringify(manifest));
  const bundle=join(root,`native-${name}.bundle`);
  const packed=spawnSync(binary,['pack','--profile','2',path,join(root,'transport-objects'),bundle],{encoding:'utf8'});
  if(packed.status!==0)throw new Error('native packet creation failed');
  const request=JSON.parse(readFileSync(join(root,'installation-upstream-request.json')));request.package=packed.stdout.trim();request.proof=proofId;
  const requestFile=join(root,`native-${name}-request.json`);writeFileSync(requestFile,JSON.stringify(request));
  return {bundle,request:requestFile};
}
function check(name,packet,expectedExit,expectedOutcome,{sandboxDigest=digest,evidence=join(root,`native-replay-${name}`),missingSupervisor=false}={}) {
  const prefix=missingSupervisor ? ['unshare','--mount','--propagation','private','--net','--','/bin/sh','-ec',
    'mount --bind /usr/bin/false /usr/bin/systemd-run; exec runuser -u runner -- "$@"','unimatrix-reviewed-control']
    : ['unshare','--net','--','runuser','-u','runner','--'];
  const r=spawnSync('sudo',[...prefix,binary,'verify-lean','--offline',packet.bundle,
    '--request',packet.request,'--installation',installation,'--sandbox',sandbox,'--sandbox-sha256',sandboxDigest,
    '--evidence-directory',evidence],{env:{PATH:'/usr/bin:/bin',LANG:'C.UTF-8'},encoding:'utf8',maxBuffer:1024*1024,timeout:180000});
  writeFileSync(join(root,`native-${name}.log`),`${r.stdout??''}\n${r.stderr??''}`);
  console.log('UNIMATRIX_NATIVE_DIAGNOSTIC '+JSON.stringify({name,exit:r.status,excerpt:`${r.stdout??''}\n${r.stderr??''}`.slice(-4000)}));
  if(r.status!==expectedExit)throw new Error(`native ${name} exit ${r.status}, wanted ${expectedExit}`);
  if(expectedExit===0 || expectedExit===5) {
    const report=JSON.parse(r.stdout);
    if(report.outcome!==expectedOutcome || report.cleanup!=='confirmed' || report.execution!=='performed' ||
       report.quiescence_before_cleanup!==true || report.cached!==false ||
       report.results.mathematical!==(expectedExit===0?'passed':'inconclusive') ||
       report.results.implementation!=='not_evaluated' || report.results.specification!=='not_evaluated')throw new Error('native scope/cleanup mismatch');
    const diagnostic = {"weakened":"statement_mismatch","incomplete-export":"axiom_policy_rejection","unapproved-export":"axiom_policy_rejection"}[name];
    if (diagnostic && report.rejection_reason !== diagnostic) throw new Error("unexpected native classification for "+name+": "+report.rejection_reason);
    if (expectedExit===0 && "rejection_reason" in report) throw new Error("unexpected acceptance diagnostic");
    const retained=JSON.parse(readFileSync(join(evidence,'result.json')));
    if(JSON.stringify(report)!==JSON.stringify(retained))throw new Error('retained report mismatch');
  } else if(JSON.parse(r.stderr).error!==expectedOutcome)throw new Error('unexpected preflight failure');
  if(missingSupervisor) {
    const failure=JSON.parse(readFileSync(join(evidence,'failure.json')));
    if(failure.mathematical!=='not_evaluated')throw new Error('infrastructure failure claimed mathematics');
    const commands=JSON.parse(readFileSync(join(evidence,'commands.json')));
    const slices=commands.flatMap(c=>c.args).filter(a=>/^unimatrixreplay[0-9a-f]+\.slice$/.test(a));
    if(!slices.length || slices.some(s=>existsSync(`/sys/fs/cgroup/${s}`)||existsSync(`/run/systemd/system/${s}`)))throw new Error('failed-start resources remain');
  }
  results.push({name,exit:r.status,outcome:expectedOutcome,network_disabled:true,expected_result_observed:true});
}
const valid=packet('valid');
check('unapproved-tree',{bundle:join(root,'installation-fixture.bundle'),request:join(root,'installation-fixture-request.json')},3,'unsupported_runtime_toolchain');
check('wrong-sandbox',valid,2,'sandbox_digest_mismatch',{sandboxDigest:'0'.repeat(64)});
if(existsSync(join(root,'native-replay-wrong-sandbox')))throw new Error('preflight created execution evidence');
check('valid',valid,0,'accepted');
check('existing-evidence',valid,4,'local_io',{evidence:join(root,'native-replay-valid')});
check('missing-supervisor',valid,3,'supervisor_command_failed',{missingSupervisor:true});
for(const name of ['weakened','incomplete-export','unapproved-export','invalid-json'])check(name,packet(name),5,'checker_nonacceptance');
const result={source:process.env.GITHUB_SHA,scope:'native offline export replay under operator-controlled Linux supervisor',results,
  independent_operators:0,implementation_proof:'not_evaluated',release:'not_qualified'};
writeFileSync(join(root,'native-result.json'),JSON.stringify(result,null,2)+'\n');
console.log('UNIMATRIX_NATIVE_REPLAY '+JSON.stringify(result));
