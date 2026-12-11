// Research harness for reviewed first-party fixtures, not a production verifier.
import {spawnSync} from 'node:child_process';
import {mkdirSync, writeFileSync} from 'node:fs';
import {resolve, join} from 'node:path';

const root = resolve('research-evidence');
mkdirSync(root, {recursive:true});
const toolBin = process.env.LEAN_PROBE_BIN;
if (!toolBin) throw new Error('explicit research toolchain is required');
const lake = join(toolBin, 'lake');
// Whitelist environment inputs; no workflow credentials enter the research command.
const env = {PATH: `${toolBin}:${process.env.PATH}`, HOME:process.env.HOME,
  USER:process.env.USER, LANG:'C.UTF-8', LAKE_NO_CACHE:'1'};
const execute = (name, args, cwd=root) => {
  const result = spawnSync('timeout', ['180', lake, ...args], {cwd,env,encoding:'utf8',maxBuffer:8*1024*1024,timeout:190000});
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
