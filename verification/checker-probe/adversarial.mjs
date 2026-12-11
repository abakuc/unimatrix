// Deterministic data-only corpus. No source compilation or submitted commands.
import {mkdirSync,readFileSync,writeFileSync,copyFileSync} from 'node:fs';
import {join} from 'node:path';
export function prepareAdversarial(root) {
  const cases=[
    {name:'incomplete-export',bytes:readFileSync(join(root,'incomplete-Solution.export')),reason:["Illegal axiom detected: 'sorryAx'"],classification:'axiom_policy_rejection'},
    {name:'unapproved-export',bytes:readFileSync(join(root,'unapproved_axiom-Solution.export')),reason:["Illegal axiom detected: 'invented'"],classification:'axiom_policy_rejection'},
    {name:'empty-export',bytes:Buffer.alloc(0),reason:["Const not found in solution: 'transfer_preserves_balance'"],classification:'missing_statement'},
    {name:'invalid-json',bytes:Buffer.from('{}\nnot json\n'),reason:['Invalid JSON:'],classification:'malformed_export'},
    {name:'invalid-utf8',bytes:Buffer.from([123,125,10,255,10]),reason:['Invalid JSON:','invalid UTF-8','invalid UTF8'],classification:'malformed_export'},
    {name:'unknown-record',bytes:Buffer.from('{}\n{"unimatrix_unknown":true}\n'),reason:['Unknown export object with keys'],classification:'malformed_export'},
    {name:'large-record',bytes:Buffer.from('{}\n'+JSON.stringify({payload:'x'.repeat(1024*1024)})+'\n'),reason:['Unknown export object with keys'],classification:'malformed_export'},
    {name:'truncated-record',bytes:Buffer.from('{}\n{"ie":'),reason:['Invalid JSON:'],classification:'malformed_export'},
  ];
  for(const c of cases) {
    const dir=join(root,`offline-${c.name}`);mkdirSync(dir);
    // Both from-export flags bypass project resolution in the pinned toolchain.
    copyFileSync(join(root,'valid-Challenge.export'),join(dir,'challenge.export'));
    copyFileSync(join(root,'offline-valid/native-config.json'),join(dir,'native-config.json'));
    writeFileSync(join(dir,'solution.export'),c.bytes);
  }
  return cases.map(({bytes,...c})=>c);
}
