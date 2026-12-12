// Controlled incomplete-write and restore drill; no general crash durability claim.
import {readFileSync,writeFileSync,existsSync,statSync} from 'node:fs';
import {join} from 'node:path';
import {createHash} from 'node:crypto';
const sha=b=>createHash('sha256').update(b).digest('hex');
export function ledgerRecovery({cli,replay,demo,final,exported,finalReport}) {
 const backup=readFileSync(exported),backupHash=sha(backup);
 const incomplete=join(demo,'incomplete-store'),restored=join(demo,'restored-store');
 cli('recovery-incomplete-init',['store','init',incomplete]);
 const addressed=join(incomplete,`package-${final.id.split(':').at(-1)}.bundle`);
 const fragment=backup.subarray(0,3);writeFileSync(addressed,fragment,{mode:0o600});
 const rejected=join(demo,'rejected-recovery.bundle');
 cli('recovery-incomplete-read',['pull',final.id,'--store',incomplete,'--output',rejected],{exit:2,error:'truncated_bundle'});
 if(existsSync(rejected))throw new Error('failed read created output');
 cli('recovery-no-silent-repair',['pin','--offline',exported,'--expect',final.id,'--store',incomplete],{exit:2,error:'truncated_bundle'});
 if(!readFileSync(addressed).equals(fragment))throw new Error('failed store silently rewritten');
 cli('recovery-backup-check',['verify','--offline',exported,'--expect',final.id]);
 cli('recovery-new-store',['store','init',restored]);
 cli('recovery-restore',['pin','--offline',exported,'--expect',final.id,'--store',restored]);
 const output=join(demo,'restored.bundle');
 cli('recovery-pull',['pull',final.id,'--store',restored,'--output',output]);
 const checked=JSON.parse(cli('recovery-check',['verify','--offline',output,'--expect',final.id]));
 if(checked.results.mathematical!=='not_evaluated'||sha(readFileSync(output))!==backupHash||(statSync(output).mode&0o777)!==0o600)throw new Error('restoration identity/privacy/scope mismatch');
 cli('recovery-no-clobber',['pull',final.id,'--store',restored,'--output',output],{exit:4,error:'local_io'});
 if(sha(readFileSync(output))!==backupHash||sha(readFileSync(exported))!==backupHash)throw new Error('retained copy changed');
 const fresh=replay('restored',{...final,bundle:output});
 if(fresh.execution_id===finalReport.execution_id||fresh.expected.package!==final.id)throw new Error('restoration reused execution');
 return {scope:'incomplete addressed file preserved; restore into new store; fresh offline replay',package:final.id,backup_sha256:backupHash,restored_sha256:sha(readFileSync(output)),failed_fragment_sha256:sha(fragment),fresh_execution_id:fresh.execution_id,storage_diversity:'not_established',power_loss_and_host_crash:'not_tested'};
}
