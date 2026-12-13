// Curate only independently created MIT ledger examples; never upload worker state or keys.
import {mkdirSync,readFileSync,writeFileSync,copyFileSync} from 'node:fs';
import {isDeepStrictEqual} from 'node:util';
import {createHash} from 'node:crypto';
const root='research-evidence/ledger-workflow',out='ledger-release';
const result=JSON.parse(readFileSync(root+'/result.json'));
if(result.source!==process.env.GITHUB_SHA||result.independent_operators!==0)throw new Error('ledger source binding');
mkdirSync(out);
const assets=[['original.bundle','ledger-original.bundle'],['original-request.json','ledger-original-request.json'],['with-evidence.bundle','ledger-fork.bundle'],['final-request.json','ledger-fork-request.json']];
for(const [file,name] of assets)copyFileSync(root+'/'+file,out+'/'+name);
const records=[];
for(const [name,prefix] of [['original','original'],['fork','final']]){
 const expected=JSON.parse(readFileSync(out+`/ledger-${name}-request.json`));
 const report=JSON.parse(readFileSync(root+`/execution-${prefix}/result.json`));
 if(report.outcome!=='accepted'||report.cleanup!=='confirmed'||report.cached!==false||!isDeepStrictEqual(report.expected,expected))throw new Error('ledger native report binding');
 records.push({name,expected,reported_mathematical:report.results.mathematical,implementation:report.results.implementation,cleanup:report.cleanup,execution_id:report.execution_id,bundle_sha256:createHash('sha256').update(readFileSync(out+`/ledger-${name}.bundle`)).digest('hex')});
}
writeFileSync(out+'/ledger-demo.json',JSON.stringify({schema:'unimatrix.ledger-release.v1',source:result.source,run:process.env.GITHUB_RUN_ID,records,independent_operators:0,licence:'MIT',scope:'generic arithmetic ledger example; historical same-operator native checking, not a production ledger or formally refined implementation'},null,2)+'\n');
copyFileSync('LICENSE',out+'/ledger-LICENSE');
writeFileSync(out+'/ledger-README.txt',`Portable generic ledger examples\nSource: ${result.source}\n\nThese MIT-licensed examples contain no customer material. The fork preserves its full dependency closure and licence attribution. The arithmetic theorems do not establish a production ledger's correctness. Attached test evidence remains submitted.\n\nFirst authenticate every file against the signed software release inventory using an independently obtained verifier and trust root. Then inspect ledger-demo.json and the expected-input request files.\n\nIntegrity (no account or network):\n  unimatrix verify --offline ledger-original.bundle --expect <package from ledger-original-request.json>\n  unimatrix verify --offline ledger-fork.bundle --expect <package from ledger-fork-request.json>\n\nMathematical reproduction (after retaining the approved tools):\n  unimatrix verify-lean --offline ledger-fork.bundle --request ledger-fork-request.json --installation /approved/lean-4.36.0-linux --sandbox /approved/bwrap --sandbox-sha256 <independently approved binary digest> --evidence-directory /private/new-evidence\n\nRead specs/native-lean-replay.md in the exact signed source archive for Linux systemd/cgroup supervision and the pinned toolchain descriptor. Neither this download nor a historical report installs or approves a toolchain. Full offline replay requires preserving those external tool binaries and the supervisor configuration. No Abakuc service is consulted.\n`);
console.log('UNIMATRIX_LEDGER_ASSETS '+JSON.stringify({source:result.source,files:7,packages:records.map(r=>r.expected.package),scope:'curated portable examples; no new execution or release authority'}));
