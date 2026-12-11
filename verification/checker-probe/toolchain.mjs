// Runner-only installation snapshot qualification. Executes no supplied toolchain.
import {spawnSync} from 'node:child_process';
import {mkdirSync,readFileSync,writeFileSync,chmodSync,unlinkSync,symlinkSync,linkSync,openSync,ftruncateSync,closeSync} from 'node:fs';
import {resolve,join} from 'node:path';
import {treeDigest} from './tree.mjs';
if(process.env.GITHUB_ACTIONS!=='true')throw new Error('remote qualification only');
const root=resolve('research-evidence'), binary=resolve('target/release/unimatrix');
const objects=join(root,'transport-objects');
const results=[];
const call=(...args)=>spawnSync(binary,args,{encoding:'utf8',maxBuffer:65536,timeout:180000});
function packageFor(name,tree) {
  const descriptor={schema:'unimatrix.lean-toolchain.v1',version:'4.36.0',target:'x86_64-unknown-linux-gnu',
    archive_sha256:'2b7ab1ed8b92d2e6abfaf41344823b510064dbc9c0260cac73eb496ab2dea6eb',tree_sha256:tree.sha256};
  const file=join(root,`installation-${name}.json`);writeFileSync(file,JSON.stringify(descriptor));
  const id=call('id','toolchain',file);if(id.status!==0)throw new Error('descriptor identity failed');
  const toolchain=id.stdout.trim();writeFileSync(join(objects,`toolchain-${toolchain.split(':').at(-1)}`),JSON.stringify(descriptor));
  const manifest=JSON.parse(readFileSync(join(root,'transport-manifest.json')));manifest.environment.toolchain=toolchain;
  const manifestFile=join(root,`installation-${name}-manifest.json`);writeFileSync(manifestFile,JSON.stringify(manifest));
  const bundle=join(root,`installation-${name}.bundle`);const packed=call('pack','--profile','2',manifestFile,objects,bundle);
  if(packed.status!==0)throw new Error(`installation bundle failed: ${packed.stderr}`);
  const request=JSON.parse(readFileSync(join(root,'check-request.json')));request.package=packed.stdout.trim();request.toolchain=toolchain;
  const requestFile=join(root,`installation-${name}-request.json`);writeFileSync(requestFile,JSON.stringify(request));
  return {bundle,requestFile};
}
function check(name,packet,installation,error=null,exit=2) {
  const r=spawnSync('sudo',['unshare','--net','--','runuser','-u','runner','--',binary,'check-toolchain','--offline',packet.bundle,
    '--request',packet.requestFile,'--installation',installation],{encoding:'utf8',maxBuffer:65536,timeout:180000});
  writeFileSync(join(root,`installation-${name}.log`),`${r.stdout??''}\n${r.stderr??''}`);
  if(error) {
    if(r.status!==exit || JSON.parse(r.stderr).error!==error)throw new Error(`unexpected ${name}: ${r.status} ${r.stderr}`);
  } else {
    if(r.status!==0)throw new Error(`installation ${name} failed: ${r.status} ${r.stderr}`);
    const report=JSON.parse(r.stdout);
    if(report.installation!=='snapshot_matched' || report.execution!=='not_performed' || report.results.mathematical!=='not_evaluated')throw new Error('installation claims execution');
  }
  results.push({name,exit:r.status,expected_result_observed:true,network_disabled:true});
}
const fixture=join(root,'installation-fixture');mkdirSync(fixture);mkdirSync(join(fixture,'bin'));mkdirSync(join(fixture,'empty'));
for(const name of ['lean','lake']){writeFileSync(join(fixture,'bin',name),'NOT EXECUTABLE CODE\n');chmodSync(join(fixture,'bin',name),0o755);}
symlinkSync('bin/lean',join(fixture,'internal'));
const fixtureTree=treeDigest(fixture),packet=packageFor('fixture',fixtureTree);
check('fixture',packet,fixture);
writeFileSync(join(fixture,'bin/lean'),'altered');check('changed-bytes',packet,fixture,'toolchain_tree_mismatch');
writeFileSync(join(fixture,'bin/lean'),'NOT EXECUTABLE CODE\n');
chmodSync(join(fixture,'bin/lean'),0o700);check('changed-mode',packet,fixture,'toolchain_tree_mismatch');chmodSync(join(fixture,'bin/lean'),0o755);
writeFileSync(join(fixture,'extra'),'extra');check('extra-entry',packet,fixture,'toolchain_tree_mismatch');unlinkSync(join(fixture,'extra'));
unlinkSync(join(fixture,'internal'));check('missing-entry',packet,fixture,'toolchain_tree_mismatch');
symlinkSync('/etc/passwd',join(fixture,'external'));check('external-link',packet,fixture,'external_installation_symlink');unlinkSync(join(fixture,'external'));
symlinkSync('missing',join(fixture,'broken'));check('broken-link',packet,fixture,'local_io',4);unlinkSync(join(fixture,'broken'));
linkSync(join(fixture,'bin/lean'),join(fixture,'hard'));check('hardlink',packet,fixture,'hardlinked_installation_entry');unlinkSync(join(fixture,'hard'));
if(spawnSync('mkfifo',[join(fixture,'pipe')]).status!==0)throw new Error('FIFO setup failed');
check('fifo',packet,fixture,'nonregular_installation_entry');unlinkSync(join(fixture,'pipe'));
const large=join(fixture,'large'),fd=openSync(large,'wx');ftruncateSync(fd,1073741825);closeSync(fd);
check('oversize-file',packet,fixture,'installation_byte_limit');unlinkSync(large);
const installed=resolve(process.env.LEAN_PROBE_BIN,'..'),tree=treeDigest(installed),real=packageFor('upstream',tree);
check('upstream',real,installed);
const result={source:process.env.GITHUB_SHA,scope:'installation snapshot binding, not execution or proof',fixtureTree,upstreamTree:tree,results};
writeFileSync(join(root,'installation-result.json'),JSON.stringify(result,null,2)+'\n');
console.log('UNIMATRIX_INSTALLATION '+JSON.stringify(result));
