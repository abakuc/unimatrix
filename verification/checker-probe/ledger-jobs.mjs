// Real offline worker qualification; fixture journal edits are explicit crash/fault injection.
import {readFileSync,writeFileSync,existsSync,mkdirSync} from 'node:fs';
import {join} from 'node:path';
import {spawn} from 'node:child_process';
export async function ledgerJobs({cli,demo,final,installation,sandbox,sandboxDigest}) {
  const queue=join(demo,'queue'),requestFile=join(demo,'job-request.json');
  const request={expected:final.request,lease_seconds:600,max_attempts:3,nonce:'01'.repeat(16),profile:'native_lean_export_v1',schema:'unimatrix.verification-job.v1'};
  const write=()=>writeFileSync(requestFile,JSON.stringify(request));write();
  const run=(name,args,options)=>JSON.parse(cli(`jobs-${name}`,['jobs',...args],options));
  run('init',['init',queue]);
  const first=run('submit',['submit',queue,'--bundle',final.bundle,'--request',requestFile]);
  const id=first.job,dir=join(queue,'jobs',`evidence-${id.split(':').at(-1)}`);
  if(first.state!=='queued'||first.mathematical!=='not_evaluated')throw new Error('job admission overstated scope');
  const duplicate=run('duplicate',['submit',queue,'--bundle',final.bundle,'--request',requestFile]);
  if(duplicate.job!==id||duplicate.operation!=='existing_job')throw new Error('job submission not idempotent');
  const work=['work',queue,id,'--installation',installation,'--sandbox',sandbox,'--sandbox-sha256',sandboxDigest];
  const completed=run('native-worker',work);
  if(completed.state!=='recorded'||completed.execution!=='fresh_native_replay'||completed.native_exit!==0)throw new Error('native job did not complete');
  const reportPath=join(dir,'reports',`evidence-${completed.report.split(':').at(-1)}`);
  const reportBytes=readFileSync(reportPath),report=JSON.parse(reportBytes);
  if(report.report.outcome!=='accepted'||report.report.cleanup!=='confirmed'||report.report.cached!==false||report.report.results.implementation!=='not_evaluated')throw new Error('native queue result scope');
  const cached=run('recorded-retry',work);
  if(cached.execution!=='not_performed'||cached.operation!=='returned_recorded_result'||cached.report!==completed.report||existsSync(join(dir,'attempt-2')))throw new Error('cached execution mislabeled');
  run('status',['status',queue,id]);
  // Reproduce a lost pointer update after a complete durable result.
  const journalPath=join(dir,'journal.json'),saved=readFileSync(journalPath),journal=JSON.parse(saved);
  writeFileSync(join(dir,'journal.pending'),saved,{mode:0o600});
  writeFileSync(journalPath,JSON.stringify({...journal,events:journal.events.slice(0,-1)}));
  const recovered=run('recover-record',['status',queue,id]);
  if(recovered.report!==completed.report||recovered.execution!=='not_performed'||existsSync(join(dir,'journal.pending')))throw new Error('journal recovery failed');
  writeFileSync(reportPath,Buffer.from('tampered'));
  cli('jobs-tampered-report',['jobs','status',queue,id],{exit:2,error:'job_report_digest_mismatch'});
  writeFileSync(reportPath,reportBytes);
  cli('jobs-cancel-terminal',['jobs','cancel',queue,id],{exit:2,error:'job_terminal'});
  request.nonce='02'.repeat(16);write();
  const cancel=run('submit-cancel',['submit',queue,'--bundle',final.bundle,'--request',requestFile]);
  run('cancel',['cancel',queue,cancel.job]);
  cli('jobs-cancelled-worker',['jobs','work',queue,cancel.job,...work.slice(3)],{exit:2,error:'job_not_claimable'});
  request.nonce='03'.repeat(16);write();
  const missing=run('submit-unavailable',['submit',queue,'--bundle',final.bundle,'--request',requestFile]);
  const unavailable=run('unavailable-worker',['work',queue,missing.job,'--installation',join(demo,'absent-installation'),'--sandbox',sandbox,'--sandbox-sha256',sandboxDigest]);
  if(unavailable.execution!=='no_completed_replay'||unavailable.native_exit===0)throw new Error('missing toolchain represented as proof success');
  request.nonce='05'.repeat(16);write();
  const raced=run('submit-concurrent',['submit',queue,'--bundle',final.bundle,'--request',requestFile]);
  const command=['jobs','work',queue,raced.job,'--installation',join(demo,'absent-installation'),'--sandbox',sandbox,'--sandbox-sha256',sandboxDigest];
  const competitor=()=>new Promise((resolve,reject)=>{
    const child=spawn('sudo',['unshare','--net','--','runuser','-u','runner','--','timeout','180',process.cwd()+'/target/release/unimatrix',...command],{env:{PATH:'/usr/bin:/bin',LANG:'C.UTF-8'},stdio:['ignore','pipe','pipe']});
    let out='',err='';child.stdout.on('data',b=>{out+=b;if(out.length>65536)child.kill('SIGKILL');});child.stderr.on('data',b=>{err+=b;if(err.length>65536)child.kill('SIGKILL');});
    child.on('error',reject);child.on('close',exit=>resolve({exit,out,err}));
  });
  const attempts=await Promise.all([competitor(),competitor()]);
  writeFileSync(join(demo,'jobs-concurrent.log'),JSON.stringify(attempts));
  for(const a of attempts){
    if(a.exit===0){if(JSON.parse(a.out).state!=='recorded')throw new Error('concurrent worker lost state');}
    else if(a.exit!==2||!['state_busy','job_not_claimable'].includes(JSON.parse(a.err).error))throw new Error('unexpected concurrent worker failure');
  }
  const racedStatus=run('concurrent-status',['status',queue,raced.job]);
  if(racedStatus.state!=='recorded'||racedStatus.attempt!==1||attempts.filter(a=>a.exit===0&&JSON.parse(a.out).execution==='no_completed_replay').length!==1)throw new Error('multiple owners completed one lease');
  // Retained staging is bounded, never purged to admit new jobs.
  for(let i=0;i<16;i++)mkdirSync(join(queue,'staging',`interrupted-${i}`),{mode:0o700});
  request.nonce='04'.repeat(16);write();
  cli('jobs-staging-quota',['jobs','submit',queue,'--bundle',final.bundle,'--request',requestFile],{exit:2,error:'job_staging_limit'});
  return {job:id,report:completed.report,native_execution:'accepted',cleanup:'confirmed',cached_retry:'not_performed',independent_operators:0,scope:'local durable queue with real native replay; not public compute admission'};
}
