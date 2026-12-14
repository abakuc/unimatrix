// Public reference-proof reproduction only. No project or commercial orchestration.
import {spawnSync} from 'node:child_process';
import {mkdirSync,readFileSync,writeFileSync,openSync,closeSync,copyFileSync,readdirSync} from 'node:fs';
import {resolve,join} from 'node:path';
import {createHash} from 'node:crypto';
import {foundationalRoots} from './export-roots.mjs';
if(process.env.GITHUB_ACTIONS!=='true')throw Error('remote qualification only');
const root=resolve('research-evidence'),out=join(root,'convergence');mkdirSync(out);
const binary=resolve('target/release/unimatrix'),toolBin=process.env.LEAN_PROBE_BIN,lake=join(toolBin,'lake');
const installation=resolve(toolBin,'..'),sandbox=resolve(process.env.BWRAP_PROBE_BIN);
const sha=b=>createHash('sha256').update(b).digest('hex'),json=v=>Buffer.from(JSON.stringify(v));
const cases=[];
function offline(name,command,args,{cwd=out,exit=0,contains,fd}={}){
 const r=spawnSync('sudo',['unshare','--net','--','runuser','-u','runner','--','env',`PATH=${toolBin}:/usr/bin:/bin`,'timeout','180',command,...args],{cwd,env:{PATH:'/usr/bin:/bin',LANG:'C.UTF-8'},encoding:'utf8',stdio:fd===undefined?undefined:['ignore',fd,'pipe'],maxBuffer:4*1024*1024,timeout:190000});
 const log=`${r.stdout??''}\n${r.stderr??''}`;writeFileSync(join(out,name+'.log'),log);
 if(r.status!==exit||(contains&&!log.includes(contains))){console.log('CONVERGENCE_DIAGNOSTIC '+JSON.stringify({name,exit:r.status,excerpt:log.slice(-3500)}));throw Error(name+' unexpected result');}
 cases.push({name,exit:r.status,expected_result_observed:true,network_disabled:true});return r.stdout;
}
const source=readFileSync('knowledge/snapshot-convergence/Snapshot.lean','utf8');
const names=['apply_monotone','current_stable','dropped_final_counterexample','equal_version_conflict_counterexample','future_version_counterexample','rehydration_converges','replay_current','replay_monotone'];
const policy={schema:'unimatrix.lean-export-policy.v1',theorem_names:names,permitted_axioms:['Classical.choice','Quot.sound','propext']};
const start=source.indexOf('theorem rehydration_converges'),body=source.indexOf(':= by',start);
if(start<0||body<start)throw Error('fixture boundary');
const variants={valid:source,incomplete:source.slice(0,body)+':= by sorry\n',weakened:source.slice(0,start)+'theorem rehydration_converges : True := by trivial\n',unapproved:source.slice(0,start)+'axiom invented : False\n'+source.slice(start,body)+':= by exact False.elim invented\n'};
const exports={};
for(const [name,solution] of Object.entries(variants)){
 const dir=join(out,name);mkdirSync(dir);
 writeFileSync(join(dir,'Challenge.lean'),source);writeFileSync(join(dir,'Solution.lean'),solution);
 writeFileSync(join(dir,'lakefile.toml'),'name = "unimatrix_snapshot_example"\nversion = "0.1.0"\n[[lean_lib]]\nname = "Challenge"\n[[lean_lib]]\nname = "Solution"\n');
 writeFileSync(join(dir,'config.json'),json({challenge_module:'Challenge',solution_module:'Solution',theorem_names:names,permitted_axioms:policy.permitted_axioms}));
 offline(name+'-manifest',lake,['update'],{cwd:dir});
 const errors={incomplete:"Illegal axiom detected: 'sorryAx'",weakened:"Challenge and solution theorem statement do not match: 'rehydration_converges'",unapproved:"Illegal axiom detected: 'invented'"};
 offline(name+'-source',lake,['comparator','--config','config.json'],{cwd:dir,exit:name==='valid'?0:1,contains:name==='valid'?'Your solution is okay!':errors[name]});
 if(name==='valid'||name==='weakened')for(const module of name==='valid'?['Challenge','Solution']:['Solution']){
  const path=join(out,`${name}-${module}.export`),fd=openSync(path,'wx',0o600);
  try{offline(name+'-export-'+module,lake,['env','leanexport',module,'--',...names,...foundationalRoots],{cwd:dir,fd});}finally{closeSync(fd);}
  exports[name+'-'+module]=readFileSync(path);
  console.log('CONVERGENCE_EXPORT '+JSON.stringify({variant:name,module,bytes:exports[name+'-'+module].length}));
 }
}
const objects=join(root,'transport-objects');
function put(kind,bytes){const file=join(out,kind+'-'+sha(bytes)+'.input');writeFileSync(file,bytes);const id=offline('id-'+kind+'-'+sha(bytes).slice(0,8),binary,['id','--profile','2',kind,file]).trim();writeFileSync(join(objects,kind+'-'+id.split(':').at(-1)),bytes);return id;}
const manifest=JSON.parse(readFileSync(join(root,'installation-upstream-manifest.json')));
manifest.name='snapshot.conditional-convergence';manifest.parents=[];manifest.subjects=[];manifest.evidence=[];
manifest.environment.configuration=put('configuration',json({purpose:'generic conditional snapshot proof',specification_mapping:'reviewed correspondence, not established refinement',implementation:'not_evaluated',assumptions:['final snapshot delivered','initial and later versions bounded by final','equal final versions carry equal snapshots']}));
manifest.specifications=[put('specification',readFileSync('knowledge/snapshot-convergence/snapshot.allium'))];
manifest.policy=put('policy',json(policy));manifest.proofs=[put('proof',exports['valid-Solution'])];manifest.statements=[put('statement',exports['valid-Challenge'])];
function pack(label,m){const file=join(out,label+'-manifest.json'),bundle=join(out,label+'.bundle');writeFileSync(file,json(m));const id=offline(label+'-pack',binary,['pack','--profile','2',file,objects,bundle]).trim();const request={package:id,proof:m.proofs[0],statement:m.statements[0],policy:m.policy,configuration:m.environment.configuration,dependencies:m.environment.dependencies,toolchain:m.environment.toolchain};const requestFile=join(out,label+'-request.json');writeFileSync(requestFile,json(request));return {id,bundle,request,requestFile};}
const packet=pack('convergence',manifest);
const published=JSON.parse(readFileSync('knowledge/snapshot-convergence/package.json'));
if(packet.id!==published.package)throw Error('published package identity changed; new knowledge version required');
function replay(label,p,exit=0){const text=offline(label,binary,['verify-lean','--offline',p.bundle,'--request',p.requestFile,'--installation',installation,'--sandbox',sandbox,'--sandbox-sha256',sha(readFileSync(sandbox)),'--evidence-directory',join(out,label+'-execution')],{exit});const r=JSON.parse(text);if(r.cleanup!=='confirmed'||r.cached!==false||r.results.implementation!=='not_evaluated'||r.results.specification!=='not_evaluated')throw Error('scope or cleanup mismatch');return r;}
const first=replay('native-original',packet);
if(first.outcome!=='accepted'||first.results.mathematical!=='passed')throw Error('mathematical check absent');
const weaker=pack('weakened',{...manifest,proofs:[put('proof',exports['weakened-Solution'])]});
const rejected=replay('native-weakened',weaker,5);
if(rejected.outcome!=='checker_nonacceptance'||rejected.results.mathematical!=='inconclusive')throw Error('wrong negative classification');
const exported=join(out,'retained.bundle');copyFileSync(packet.bundle,exported);
const second=replay('native-retained',{...packet,bundle:exported});
if(second.outcome!=='accepted'||first.execution_id===second.execution_id)throw Error('fresh retained replay missing');
const wrong={...packet.request,package:weaker.id};const wrongFile=join(out,'wrong-request.json');writeFileSync(wrongFile,json(wrong));
offline('wrong-package',binary,['prepare-check','--offline',packet.bundle,'--request',wrongFile],{exit:2,contains:'package_mismatch'});
const publicDir=resolve('convergence-release');mkdirSync(publicDir);
for(const [from,to] of [[packet.bundle,'convergence.bundle'],[packet.requestFile,'request.json'],['knowledge/snapshot-convergence/Snapshot.lean','Snapshot.lean'],['knowledge/snapshot-convergence/snapshot.allium','snapshot.allium'],['knowledge/snapshot-convergence/snapshot.initial.json','snapshot.initial.json'],['knowledge/snapshot-convergence/README.md','README.md'],['LICENSE','LICENSE'],['verification/checker-probe/LEAN-LICENSE','LEAN-LICENSE']])copyFileSync(from,join(publicDir,to));
const result={source:process.env.GITHUB_SHA,package:packet.id,bundle_sha256:sha(readFileSync(packet.bundle)),registered_theorems:names,mathematical:'passed',specification_mapping:'not_evaluated',implementation:'not_evaluated',empirical:'not_evaluated',native_executions:2,independent_operators:0,public_contents:'generic proof only; no project source, private evidence or commercial orchestration',cases};
writeFileSync(join(out,'result.json'),JSON.stringify(result,null,2)+'\n');
const inventory={schema:'unimatrix.public-knowledge-example.v1',source:process.env.GITHUB_SHA,package:packet.id,assets:readdirSync(publicDir).sort().map(name=>{const b=readFileSync(join(publicDir,name));return {name,size:b.length,sha256:sha(b)};}),scope:'generic conditional proof; no implementation refinement or independent operator'};
writeFileSync(join(publicDir,'inventory.json'),JSON.stringify(inventory,null,2)+'\n');
console.log('UNIMATRIX_CONVERGENCE '+JSON.stringify(result));
