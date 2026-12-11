// Reviewed replay fixtures only. This is not a production sandbox adapter.
import {spawnSync} from 'node:child_process';
import {readFileSync,writeFileSync,unlinkSync,readdirSync,realpathSync} from 'node:fs';
import {resolve,join} from 'node:path';
import {createHash,randomBytes} from 'node:crypto';
import {createServer} from 'node:net';

const root = resolve('research-evidence');
const bin = process.env.LEAN_PROBE_BIN;
if (!bin) throw new Error('explicit toolchain required');
const toolchain = realpathSync(resolve(bin,'..'));
if (!process.env.BWRAP_PROBE_BIN) throw new Error('explicit pinned sandbox tool required');
const bwrap = realpathSync(process.env.BWRAP_PROBE_BIN);
const which = realpathSync('/usr/bin/which');
const hash = path => createHash('sha256').update(readFileSync(path)).digest('hex');
const software = ['/usr','/lib','/lib64'];
const limits = ['--as=4294967296','--cpu=30','--fsize=8388608','--nofile=128','--nproc=256'];
const profile = ['--unshare-all','--die-with-parent','--new-session','--clearenv'];
for (const path of software) profile.push('--ro-bind',path,path);
profile.push('--dir','/home','--dir','/root','--dir','/run/user','--dir','/var',
  '--symlink','usr/bin','/bin','--proc','/proc','--dev','/dev',
  '--size','67108864','--tmpfs','/tmp','--ro-bind',toolchain,'/toolchain',
  '--dir','/support','--ro-bind',which,'/support/which',
  '--setenv','PATH','/support:/toolchain/bin:/usr/bin:/bin','--setenv','HOME','/tmp','--setenv','LANG','C.UTF-8',
  '--setenv','LEAN_NUM_THREADS','1','--setenv','LEAN_STACK_SIZE_KB','65536');
const sentinel = randomBytes(32).toString('hex');
const secretPath = join(root,'host-canary-secret');
writeFileSync(secretPath,sentinel,{flag:'wx',mode:0o600});
const env = {PATH:'/usr/bin:/bin',HOME:process.env.HOME,LANG:'C.UTF-8',UNIMATRIX_SANDBOX_CANARY:sentinel};
const execute = (name,dir,command) => {
  const r = spawnSync('/usr/bin/prlimit',[...limits,'--',bwrap,...profile,
    '--ro-bind',dir,'/work','--chdir','/work','--',...command],
    {env,encoding:'utf8',input:'',maxBuffer:1024*1024,timeout:60000});
  const text = `${r.stdout ?? ''}\n${r.stderr ?? ''}`;
  // No secret contents should ever be printed by the reviewed canary.
  writeFileSync(join(root,`sandbox-${name}.log`),text.replaceAll(sentinel,'[canary-redacted]'));
  console.log('UNIMATRIX_SANDBOX_DIAGNOSTIC '+JSON.stringify({name,exit:r.status,signal:r.signal,error:r.error?.code??null,excerpt:text.slice(-2000).replaceAll(sentinel,'[canary-redacted]')}));
  return {exit:r.status,signal:r.signal,error:r.error?.code??null,text};
};
const server = createServer(socket=>socket.destroy());
await new Promise((ok,fail)=>{server.once('error',fail);server.listen(0,'127.0.0.1',ok);});
const port = server.address().port;
try {
  const host = spawnSync('/usr/bin/python3',['-c',`import socket; socket.create_connection(('127.0.0.1',${port}),2).close()`],{env:{PATH:'/usr/bin:/bin'},encoding:'utf8',timeout:5000});
  if(host.status !== 0) throw new Error('host listener positive control failed');
  const dir = join(root,'offline-valid');
  const allowed = new Set(['lakefile.toml','lake-manifest.json','config.json','native-config.json','challenge.export','solution.export']);
  for (const name of ['valid','weakened']) {
    if(readdirSync(join(root,`offline-${name}`)).some(n=>!allowed.has(n))) throw new Error('unexpected replay project content');
  }
  const canary = `import os,socket,errno,resource\nassert resource.getrlimit(resource.RLIMIT_AS)[0] == 4294967296\nassert resource.getrlimit(resource.RLIMIT_CPU)[0] == 30\nassert resource.getrlimit(resource.RLIMIT_NPROC)[0] == 256\nassert os.statvfs('/tmp').f_blocks * os.statvfs('/tmp').f_frsize == 67108864\nassert 'UNIMATRIX_SANDBOX_CANARY' not in os.environ\nassert not os.path.exists(${JSON.stringify(secretPath)})\nassert not os.path.exists('/home/runner')\nassert os.listdir('/home') == [] and os.listdir('/root') == [] and os.listdir('/run/user') == [] and os.listdir('/var') == []\ntry:\n open('/work/write-denied','w')\n raise AssertionError('project writable')\nexcept OSError as e:\n assert e.errno == errno.EROFS\ntry:\n socket.create_connection(('127.0.0.1',${port}),2).close()\n raise AssertionError('host listener reachable')\nexcept OSError as e:\n assert e.errno in (errno.ECONNREFUSED,errno.ENETUNREACH,errno.EHOSTUNREACH)\nprint('CANARIES_PASSED')\n`;
  const c = execute('canaries',dir,['/usr/bin/python3','-c',canary]);
  if(c.exit!==0 || !c.text.includes('CANARIES_PASSED')) throw new Error('sandbox canaries failed');
  const results = {};
  for (const name of ['valid','weakened']) {
    const r = execute(name,join(root,`offline-${name}`),['/toolchain/bin/lake','comparator','--config','native-config.json',
      '--challenge-from-export','challenge.export','--solution-from-export','solution.export']);
    const expected = name==='valid' ? r.exit===0 && r.text.includes('Your solution is okay!')
      : r.exit===1 && r.text.includes("Challenge and solution theorem statement do not match: 'transfer_preserves_balance'");
    if(!expected || /Resolving dependencies|Building |Exporting /.test(r.text)) throw new Error(`sandbox replay failed: ${name}`);
    results[name]={exit:r.exit,expected_result_observed:true};
  }
  const result = {source:process.env.GITHUB_SHA,scope:'reviewed replay experiment; not production sandbox qualification',
    canaries:'passed',host_network_positive_control:'passed',results,profile,limits,
    identities:{bubblewrap:hash(bwrap),bubblewrap_source:'sha256:0e85c8702248b8dd64144f594147553650cdd0e4c951690345faace79c217c4d',which:hash(which),prlimit:hash('/usr/bin/prlimit'),lake:hash(join(toolchain,'bin/lake')),
      configuration:hash(join(dir,'native-config.json')),challenge:hash(join(dir,'challenge.export')),solution:hash(join(dir,'solution.export'))},
    limitations:['per-process limits, not aggregate accounting','descendant cleanup after timeout unqualified','adversarial parser/resource cases pending','host/kernel/system libraries remain trusted']};
  writeFileSync(join(root,'sandbox-result.json'),JSON.stringify(result,null,2)+'\n');
  console.log('UNIMATRIX_SANDBOX_RESEARCH '+JSON.stringify(result));
} finally {
  server.close();
  unlinkSync(secretPath);
}
