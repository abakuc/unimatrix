// Runner-only qualification of reviewed fixtures. Not a production worker.
import {spawnSync} from 'node:child_process';
import {readFileSync,writeFileSync,mkdirSync,copyFileSync,existsSync,readdirSync,realpathSync} from 'node:fs';
import {resolve,join} from 'node:path';
import {createHash,randomBytes} from 'node:crypto';
import {processLimits,replayProfile} from './profile.mjs';
import {prepareAdversarial} from './adversarial.mjs';

if(process.env.GITHUB_ACTIONS !== 'true' || process.platform !== 'linux' || process.getuid() === 0)
  throw new Error('requires the unprivileged ephemeral GitHub Linux runner');
const root = resolve('research-evidence');
const input = join(root,'aggregate-inputs'); mkdirSync(input);
copyFileSync('verification/checker-probe/resource-fixture.py',join(input,'fixture.py'));
if(!process.env.LEAN_PROBE_BIN || !process.env.BWRAP_PROBE_BIN) throw new Error('explicit tools required');
const toolchain = realpathSync(resolve(process.env.LEAN_PROBE_BIN,'..'));
const bwrap = realpathSync(process.env.BWRAP_PROBE_BIN);
const profile = replayProfile(toolchain,realpathSync('/usr/bin/which'));
const hash = path => createHash('sha256').update(readFileSync(path)).digest('hex');
const delay = ms => new Promise(ok=>setTimeout(ok,ms));
const cleanEnv = {PATH:'/usr/bin:/bin',LANG:'C.UTF-8'};
function command(exe,args,inputText) {
  return spawnSync(exe,args,{env:cleanEnv,input:inputText,encoding:'utf8',maxBuffer:1024*1024,timeout:15000});
}
function requireResult(r,label) {
  if(r.status !== 0) throw new Error(`${label}: ${(r.stderr??'').slice(-1500)}`);
  return r.stdout.trim();
}
const privileged = (exe,args,inputText) => requireResult(command('/usr/bin/sudo',['-n',exe,...args],inputText),exe);
const systemctl = (...args) => privileged('/usr/bin/systemctl',args);
const parsePairs = text => Object.fromEntries(text.trim().split('\n').filter(Boolean).map(line=>{
  const at=line.indexOf('='); return [line.slice(0,at),line.slice(at+1)];
}));
const parseCounters = text => Object.fromEntries(text.trim().split('\n').filter(Boolean).map(line=>{
  const [key,value]=line.trim().split(/\s+/); return [key,Number(value)];
}));
function properties(unit) {
  return parsePairs(systemctl('show',unit,'--property=ActiveState,SubState,Result,ExecMainCode,ExecMainStatus,MainPID,RuntimeMaxUSec,KillMode,TimeoutStopUSec,SendSIGKILL,OOMPolicy,User,Group,Delegate,NoNewPrivileges'));
}
const controlFiles = ['memory.max','memory.swap.max','pids.max','cpu.max','memory.events','pids.events','cpu.stat','cgroup.events','pids.current','memory.current'];
function snapshot(path) {
  return Object.fromEntries(controlFiles.map(name=>[name,readFileSync(join(path,name),'utf8').trim()]));
}
function tasks(path) {
  const found=[];
  const walk = (dir,depth) => {
    if(depth>8 || found.length>256) throw new Error('unexpected cgroup traversal size');
    const file=join(dir,'cgroup.threads');
    if(existsSync(file)) found.push(...readFileSync(file,'utf8').trim().split('\n').filter(Boolean));
    for(const e of readdirSync(dir,{withFileTypes:true})) if(e.isDirectory()) walk(join(dir,e.name),depth+1);
  };
  walk(path,0); return found;
}
function pidEvents(path) {
  const observed=[];
  const visit=(dir,depth)=>{
    if(depth>8 || observed.length>256) throw new Error('unexpected cgroup event traversal size');
    try {
      observed.push({path:dir.slice(path.length)||'/',events:parseCounters(readFileSync(join(dir,'pids.events'),'utf8'))});
      for(const e of readdirSync(dir,{withFileTypes:true})) if(e.isDirectory()) visit(join(dir,e.name),depth+1);
    } catch(error) { if(error.code!=='ENOENT' || dir===path) throw error; }
  };
  visit(path,0); return observed;
}
async function quiescent(path) {
  for(let i=0;i<50;i++) {
    if(parseCounters(readFileSync(join(path,'cgroup.events'),'utf8')).populated===0 && tasks(path).length===0) return;
    await delay(100);
  }
  throw new Error('descendants remain after supervisor termination');
}
const report = {source:process.env.GITHUB_SHA,scope:'reviewed aggregate resource/cleanup research; not production qualification',status:'running',cases:[],
  toolchain_tree:JSON.parse(readFileSync(join(root,'installation-result.json'),'utf8')).upstreamTree,
  tools:{systemd_run:hash('/usr/bin/systemd-run'),systemctl:hash('/usr/bin/systemctl'),bubblewrap:hash(bwrap),
    profile:hash('verification/checker-probe/profile.mjs'),fixture:hash('verification/checker-probe/resource-fixture.py')},
  limitations:['host/kernel/systemd and controller remain trusted','no arbitrary submitted code interface','host reboot/controller crash reconciliation not qualified','native mathematical adapter remains unavailable']};

async function runCase(name,{memory=1073741824,pids=64,quota=100,seconds=60,mode=null,direct=false,expectedFailure=null}={}) {
  const token=randomBytes(10).toString('hex');
  const slice=`unimatrixaggregate${token}.slice`, service=`unimatrixaggregate${token}.service`;
  const unitFile=`/run/systemd/system/${slice}`;
  const record={name,slice,service,status:'running',requested:{memory,pids,quota,seconds},direct_reviewed_canary:direct};
  report.cases.push(record);
  let cgroup,created=false;
  let failure;
  try {
    if(existsSync(unitFile)) throw new Error('unit collision');
    const definition=`[Unit]\nDescription=Unimatrix reviewed resource experiment\n[Slice]\nMemoryAccounting=yes\nMemoryMax=${memory}\nMemorySwapMax=0\nTasksAccounting=yes\nTasksMax=${pids}\nCPUAccounting=yes\nCPUQuota=${quota}%\nCPUQuotaPeriodSec=100ms\n`;
    // Only this cryptographically unique, root-owned runtime unit is created.
    privileged('/usr/bin/tee',[unitFile],definition); created=true;
    writeFileSync(join(root,`aggregate-${name}.slice`),definition);
    systemctl('daemon-reload'); systemctl('start',slice);
    const relative=systemctl('show',slice,'--property=ControlGroup','--value');
    if(relative !== `/${slice}`) throw new Error('unexpected parent cgroup path');
    cgroup=`/sys/fs/cgroup${relative}`;
    record.before=snapshot(cgroup);
    if(record.before['memory.max']!==String(memory) || record.before['memory.swap.max']!=='0' ||
       record.before['pids.max']!==String(pids) || record.before['cpu.max']!==`${quota*1000} 100000`)
      throw new Error('effective aggregate limits do not match requested limits');
    const dir=mode ? input : join(root,`offline-${name}`);
    if(!mode)record.inputs=Object.fromEntries(['challenge.export','solution.export','native-config.json'].map(file=>[file,hash(join(dir,file))]));
    const payload=mode ? ['/usr/bin/python3','-u','/work/fixture.py',mode] :
      ['/toolchain/bin/lake','comparator','--config','native-config.json','--challenge-from-export','challenge.export','--solution-from-export','solution.export'];
    let exec=['/usr/bin/env','-i','PATH=/usr/bin:/bin','HOME=/tmp','LANG=C.UTF-8','/usr/bin/prlimit',...processLimits,'--',bwrap,...profile,
      '--ro-bind',dir,'/work','--chdir','/work','--',...payload];
    if(direct) {
      if(mode!=='supervisor-timeout') throw new Error('only the fixed supervisor timeout canary may run directly');
      exec=['/usr/bin/env','-i','PATH=/usr/bin:/bin','LANG=C.UTF-8','/usr/bin/python3','-u',join(input,'fixture.py'),mode];
    }
    const start=Date.now();
    privileged('/usr/bin/systemd-run',['--quiet',`--unit=${service}`,`--slice=${slice}`,'--service-type=exec','--remain-after-exit',
      `--uid=${process.getuid()}`,`--gid=${process.getgid()}`,
      `--property=RuntimeMaxSec=${seconds}s`,'--property=TimeoutStopSec=1s','--property=KillMode=control-group',
      '--property=SendSIGKILL=yes','--property=OOMPolicy=kill','--property=Delegate=no','--property=NoNewPrivileges=yes',
      '--property=StandardOutput=journal','--property=StandardError=journal',
      '--property=LogRateLimitIntervalSec=1s','--property=LogRateLimitBurst=100','--',...exec]);
    record.launcher_returned=true;
    let terminal;
    record.pid_event_observations=[];
    while(Date.now()-start < (seconds+15)*1000) {
      for(const observation of pidEvents(cgroup)) {
        if(observation.events.max>0 && !record.pid_event_observations.some(o=>o.path===observation.path && o.events.max===observation.events.max))
          record.pid_event_observations.push(observation);
      }
      const state=properties(service);
      if(state.ActiveState==='failed' || (state.ActiveState==='active' && state.SubState==='exited')) { terminal=state;break; }
      if(state.ActiveState==='inactive') throw new Error('service disappeared without retained terminal state');
      await delay(100);
    }
    if(!terminal) throw new Error('supervisor terminal result unavailable within bound');
    record.elapsed_ms=Date.now()-start; record.supervisor=terminal;
    const objectPath='/org/freedesktop/systemd1/unit/'+service.replace('.', '_2e');
    const runtime=privileged('/usr/bin/busctl',['get-property','org.freedesktop.systemd1',objectPath,'org.freedesktop.systemd1.Service','RuntimeMaxUSec']);
    const stopGrace=privileged('/usr/bin/busctl',['get-property','org.freedesktop.systemd1',objectPath,'org.freedesktop.systemd1.Service','TimeoutStopUSec']);
    record.deadline_usec=runtime; record.stop_grace_usec=stopGrace;
    if(runtime!==`t ${seconds*1000000}` || stopGrace!=='t 1000000') throw new Error('supervisor deadline/grace differs');
    if(terminal.KillMode!=='control-group' || terminal.SendSIGKILL!=='yes' || terminal.OOMPolicy!=='kill' ||
      terminal.Delegate!=='no' || terminal.NoNewPrivileges!=='yes' || terminal.User!==String(process.getuid()) || terminal.Group!==String(process.getgid()))
      throw new Error('supervisor enforcement properties differ');
    // Never force-stop first and then pretend the service deadline cleaned up.
    await quiescent(cgroup); record.quiescence_before_cleanup=true;
    record.after=snapshot(cgroup);
    const log=privileged('/usr/bin/journalctl',['--unit',service,'--no-pager','--output=cat']);
    writeFileSync(join(root,`aggregate-${name}.log`),log+'\n');
    record.diagnostic_excerpt=log.slice(-1500);
    if(!mode && /Resolving dependencies|Building |Exporting /.test(log))throw new Error('unexpected source execution during export replay');
    const success=terminal.Result==='success' && terminal.ExecMainStatus==='0';
    const memoryEvents=parseCounters(record.after['memory.events']);
    const pidsLimitObserved=record.pid_event_observations.some(o=>o.events.max>0);
    const cpuEvents=parseCounters(record.after['cpu.stat']);
    if(expectedFailure) {
      if(terminal.Result!=='exit-code' || terminal.ExecMainStatus!=='1' || memoryEvents.oom_kill>0 ||
        log.includes('Your solution is okay!') || !expectedFailure.reason.some(reason=>log.includes(reason)))
        throw new Error('adversarial export did not fail for its required reason');
      record.classification=expectedFailure.classification;
    } else if(name==='valid') {
      if(!success || !log.includes('Your solution is okay!')) throw new Error('valid proof failed under aggregate bounds');
      record.classification='research_mathematical_acceptance';
    } else if(name==='weakened') {
      if(terminal.Result!=='exit-code' || terminal.ExecMainStatus!=='1' || !log.includes("Challenge and solution theorem statement do not match: 'transfer_preserves_balance'"))
        throw new Error('weakened statement did not fail for expected reason');
      record.classification='statement_mismatch';
    } else if(mode==='memory') {
      if(success || !(memoryEvents.oom_kill>0) || !log.includes('MEMORY_READY')) throw new Error('no attributable cgroup OOM failure');
      record.classification='resource_exhaustion';
    } else if(mode==='tasks') {
      if(!success || !pidsLimitObserved || !log.includes('TASK_LIMIT_OBSERVED')) throw new Error('no attributable task-limit rejection');
      record.classification='task_limit_control';
    } else if(mode==='cpu') {
      if(!success || !(cpuEvents.nr_throttled>0) || !log.includes('CPU_WORKERS_COMPLETED')) throw new Error('CPU quota control failed');
      record.classification='cpu_throttle_control';
    } else {
      if(terminal.Result!=='timeout' || !log.includes('DESCENDANTS_READY')) throw new Error('timeout/descendant readiness not established');
      if(direct && terminal.ExecMainStatus!=='9') throw new Error('TERM-resistant main was not killed with SIGKILL');
      record.classification='timeout';
    }
    record.status='passed';
  } catch(error) { record.status='failed';record.error=error.message;failure=error; }
  finally {
    try {
      if(created) {
        // Cleanup after failed controls still runs, but cannot turn failure into pass.
        command('/usr/bin/sudo',['-n','/usr/bin/systemctl','stop',service]);
        command('/usr/bin/sudo',['-n','/usr/bin/systemctl','reset-failed',service]);
        systemctl('stop',slice);
        privileged('/usr/bin/rm',['--',unitFile]); systemctl('daemon-reload');
        if(cgroup) {
          for(let i=0;i<50 && existsSync(cgroup);i++) await delay(100);
          if(existsSync(cgroup)) throw new Error('parent cgroup was not removed');
        }
        record.owned_cgroup_removed=true;
      }
    } catch(error) { record.cleanup_error=error.message;record.status='failed';failure??=error; }
    writeFileSync(join(root,`aggregate-${name}.json`),JSON.stringify(record,null,2)+'\n');
    console.log('UNIMATRIX_AGGREGATE_CASE '+JSON.stringify({source:report.source,name,status:record.status,
      classification:record.classification,supervisor:record.supervisor,quiescent:record.quiescence_before_cleanup,
      removed:record.owned_cgroup_removed,counters:record.after,pid_events:record.pid_event_observations,
      inputs:record.inputs,diagnostic:record.diagnostic_excerpt,error:record.error,cleanup_error:record.cleanup_error}));
  }
  if(failure) throw failure;
}
try {
  if(!existsSync('/sys/fs/cgroup/cgroup.controllers')) throw new Error('cgroup v2 unavailable');
  report.systemd=requireResult(command('/usr/bin/systemd',['--version']),'systemd version');
  report.kernel=requireResult(command('/usr/bin/uname',['-sr']),'kernel version');
  await runCase('valid'); await runCase('weakened');
  await runCase('memory',{memory:134217728,mode:'memory'});
  await runCase('tasks',{memory:268435456,pids:32,mode:'tasks'});
  await runCase('cpu',{quota:10,mode:'cpu'});
  await runCase('timeout',{seconds:2,mode:'timeout'});
  await runCase('supervisor-timeout',{seconds:2,mode:'supervisor-timeout',direct:true});
  for(const control of prepareAdversarial(root))await runCase(control.name,{expectedFailure:control});
  report.status='passed';
} catch(error) { report.status='failed';report.error=error.message;process.exitCode=1; }
finally {
  writeFileSync(join(root,'aggregate-result.json'),JSON.stringify(report,null,2)+'\n');
  console.log('UNIMATRIX_AGGREGATE_RESEARCH '+JSON.stringify({source:report.source,status:report.status,kernel:report.kernel,systemd:report.systemd?.split('\n')[0],
    cases:report.cases.map(r=>({name:r.name,status:r.status,classification:r.classification,removed:r.owned_cgroup_removed})),
    error:report.error,limitations:report.limitations}));
}
