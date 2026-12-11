// Research harness for reviewed first-party fixtures, not a production verifier.
import {spawnSync} from 'node:child_process';
import {mkdirSync, writeFileSync, readFileSync, openSync, closeSync, statSync, copyFileSync} from 'node:fs';
import {resolve, join} from 'node:path';
import {createHash} from 'node:crypto';

const root = resolve('research-evidence');
mkdirSync(root, {recursive:true});
copyFileSync(resolve('verification/checker-probe/LEAN-LICENSE'),join(root,'LEAN-LICENSE'));
writeFileSync(join(root,'ATTRIBUTION.txt'),'Original fixture and Unimatrix code: Abakuc, MIT.\nExported Lean/Std definitions retain upstream Apache-2.0 licensing and attribution to Microsoft Corporation and Lean contributors.\nUpstream: https://github.com/leanprover/lean4/tree/v4.36.0\nThe Lean toolchain itself is not redistributed in these artifacts.\n');
const toolBin = process.env.LEAN_PROBE_BIN;
if (!toolBin) throw new Error('explicit research toolchain is required');
const lake = join(toolBin, 'lake');
// Whitelist environment inputs; no workflow credentials enter the research command.
const env = {PATH: `${toolBin}:${process.env.PATH}`, HOME:process.env.HOME,
  USER:process.env.USER, LANG:'C.UTF-8', LAKE_NO_CACHE:'1'};
const execute = (name, args, cwd=root, offline=false) => {
  const command = offline ? 'sudo' : 'timeout';
  const commandArgs = offline
    ? ['unshare','--net','--','runuser','-u','runner','--','env',`PATH=${env.PATH}`,'timeout','180',lake,...args]
    : ['180',lake,...args];
  const result = spawnSync(command, commandArgs, {cwd,env,encoding:'utf8',maxBuffer:8*1024*1024,timeout:190000});
  writeFileSync(join(root, `${name}.log`), `${result.stdout ?? ''}\n${result.stderr ?? ''}\n`);
  console.log('UNIMATRIX_PROBE_DIAGNOSTIC '+JSON.stringify({name,exit:result.status,
    excerpt:`${result.stdout ?? ''}\n${result.stderr ?? ''}`.slice(-3000)}));
  return {exit:result.status,signal:result.signal,error:result.error?.code ?? null, text:`${result.stdout ?? ''}\n${result.stderr ?? ''}`};
};
execute('version', ['--version']);
execute('help', ['comparator', '--help']);
const statement = 'theorem transfer_preserves_balance (debit credit amount : Int) :\n  (debit - amount) + (credit + amount) = debit + credit';
const challenge = `import Std\n${statement} := by sorry\n`;
const fixtures = {
  valid: `import Std\n${statement} := by omega\n`,
  incomplete: challenge,
  weakened: 'import Std\ntheorem transfer_preserves_balance (debit credit amount : Int) : True := by trivial\n',
  unapproved_axiom: `import Std\naxiom invented (debit credit amount : Int) : (debit - amount) + (credit + amount) = debit + credit\n${statement} := by exact invented debit credit amount\n`,
};
const results = {};
const expectedRejections = {
  incomplete: "Illegal axiom detected: 'sorryAx'",
  weakened: "Challenge and solution theorem statement do not match: 'transfer_preserves_balance'",
  unapproved_axiom: "Illegal axiom detected: 'invented'",
};
for (const [name, solution] of Object.entries(fixtures)) {
  const dir = join(root, name); mkdirSync(dir);
  writeFileSync(join(dir,'lakefile.toml'), 'name = "unimatrix_checker_probe"\nversion = "0.1.0"\n[[lean_lib]]\nname = "Challenge"\n[[lean_lib]]\nname = "Solution"\n');
  writeFileSync(join(dir,'Challenge.lean'), challenge);
  writeFileSync(join(dir,'Solution.lean'), solution);
  writeFileSync(join(dir,'config.json'), JSON.stringify({challenge_module:'Challenge',solution_module:'Solution',theorem_names:['transfer_preserves_balance'],permitted_axioms:['propext','Quot.sound','Classical.choice']}));
  // Generate the dependency manifest from our data-only, dependency-free lakefile.
  // Do not compile submitted source outside the comparator sandbox.
  const prepared = execute(`${name}-manifest`, ['update'], dir);
  if (prepared.exit !== 0) throw new Error('research dependency manifest preparation failed');
  const result = execute(name, ['comparator','--config','config.json'], dir);
  results[name] = {exit:result.exit,signal:result.signal,error:result.error,
    accepted:result.exit === 0 && result.text.includes('Your solution is okay!'),
    expected_rejection_observed:name === 'valid' ? null : result.exit === 1 && result.text.includes(expectedRejections[name])};
}
const report = {schema:1,source:process.env.GITHUB_SHA,toolchain:'Lean 4.36.0',scope:'capability research only; no production adapter or sandbox qualification',results};
writeFileSync(join(root,'result.json'), JSON.stringify(report,null,2)+'\n');
console.log('UNIMATRIX_CHECKER_RESEARCH '+JSON.stringify(report));
// Infrastructure failure must not satisfy a mathematical negative control.
if (!results.valid.accepted || Object.entries(results).some(([n,r])=>n !== 'valid' && !r.expected_rejection_observed)) process.exitCode=1;

// Export only the reviewed modules above. Never expose this producer as an
// arbitrary source-input interface. The replay below receives data alone.
if (!process.exitCode) {
  const roots = ['transfer_preserves_balance','propext','Quot.sound','Classical.choice',
    'Quot','Quot.mk','Quot.lift','Quot.ind','Nat.add','Nat.sub','Nat.mul','Nat.pow',
    'Nat.gcd','Nat.div','Nat.mod','Nat.beq','Nat.ble','Nat.land','Nat.lor','Nat.xor',
    'Nat.shiftLeft','Nat.shiftRight','String.ofList','Char.ofNat','List','eagerReduce',
    'Nat','String','String.mk','Char','optParam','autoParam','semiOutParam','outParam'];
  const exports = {};
  for (const [fixture, module] of [['valid','Challenge'],['valid','Solution'],['weakened','Solution'],['incomplete','Solution'],['unapproved_axiom','Solution']]) {
    const name = `${fixture}-${module}`;
    const path = join(root, `${name}.export`);
    const fd = openSync(path,'wx',0o600);
    let result;
    try {
      result = spawnSync('timeout',['180','prlimit','--fsize=8388608','--',lake,'env','leanexport',module,'--',...roots],
        {cwd:join(root,fixture),env,encoding:'utf8',stdio:['ignore',fd,'pipe'],maxBuffer:65536,timeout:190000});
    } finally { closeSync(fd); }
    writeFileSync(join(root,`${name}-export.log`),result.stderr ?? '');
    if (result.status !== 0) throw new Error(`reviewed fixture export failed: ${name}`);
    const size = statSync(path).size;
    exports[name] = {bytes:size,sha256:createHash('sha256').update(readFileSync(path)).digest('hex'),fits_object_profile:size <= 1048576};
  }
  const offline = {};
  for (const fixture of ['valid','weakened']) {
    const dir = join(root,`offline-${fixture}`); mkdirSync(dir);
    for (const file of ['lakefile.toml','lake-manifest.json','config.json']) copyFileSync(join(root,'valid',file),join(dir,file));
    copyFileSync(join(root,'valid-Challenge.export'),join(dir,'challenge.export'));
    copyFileSync(join(root,`${fixture}-Solution.export`),join(dir,'solution.export'));
    const r = execute(`offline-${fixture}`,['comparator','--config','config.json',
      '--challenge-from-export','challenge.export','--solution-from-export','solution.export'],dir,true);
    const noBuild = !/Resolving dependencies|Building |Exporting /.test(r.text);
    const expected = fixture === 'valid' ? r.exit === 0 && r.text.includes('Your solution is okay!')
      : r.exit === 1 && r.text.includes(expectedRejections.weakened);
    offline[fixture] = {exit:r.exit,source_free:true,network_disabled:true,no_build_observed:noBuild,expected_result_observed:expected};
    if (!expected || !noBuild) process.exitCode=1;
  }
  const replay = {schema:1,source:process.env.GITHUB_SHA,scope:'reviewed exported proof data; no native mathematical adapter',exports,offline};
  writeFileSync(join(root,'offline-result.json'),JSON.stringify(replay,null,2)+'\n');
  console.log('UNIMATRIX_OFFLINE_EXPORT '+JSON.stringify(replay));
}
