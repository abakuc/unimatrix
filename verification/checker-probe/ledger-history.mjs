// Composition of existing qualified CLI boundaries; public fixture keys only.
import {readFileSync,writeFileSync} from 'node:fs';
import {join} from 'node:path';
export function ledgerHistory({cli,demo,keyDir,seed,publicKey,original,final,envelope}) {
  const log='log:'+ '17'.repeat(32), file=name=>join(demo,`history-${name}`);
  const call=(name,args,options)=>JSON.parse(cli(`history-${name}`,args,options));
  let state=call('init',['log','init','--log',log,'--output',file('0')]);
  const entries=[original.id,final.id,readFileSync(envelope).toString('utf8')];
  const checkpoints=[];
  for(let i=0;i<entries.length;i++) {
    writeFileSync(file(`entry-${i}`),entries[i]);
    const before=readFileSync(file(String(i)));
    state=call(`append-${i}`,['log','append',file(String(i)),'--expect-root',state.root,'--expect-size',String(i),'--entry',file(`entry-${i}`),'--output',file(String(i+1))]);
    if(!before.equals(readFileSync(file(String(i))))||state.publication!=='not_performed')throw new Error('history changed parent or claimed publication');
    call(`checkpoint-${i}`,['log','checkpoint',file(String(i+1)),'--output',file(`checkpoint-${i}`)]);
    call(`sign-${i}`,['checkpoint','sign',file(`checkpoint-${i}`),'--key',seed,'--output',file(`signed-${i}`)]);
    checkpoints.push(call(`authenticate-${i}`,['checkpoint','verify',file(`signed-${i}`),'--log',log,'--public-key',publicKey]));
  }
  for(let i=0;i<entries.length;i++) {
    call(`path-${i}`,['log','inclusion',file('3'),'--index',String(i),'--output',file(`path-${i}`)]);
    call(`inclusion-${i}`,['transparency','inclusion','--leaf',file(`entry-${i}`),'--index',String(i),'--size','3','--root',state.root,'--path',file(`path-${i}`)]);
  }
  call('consistency',['log','consistency',file('3'),'--first-size','1','--output',file('consistency')]);
  const request={previous_envelope_base64:readFileSync(file('signed-0')).toString('base64'),next_envelope_base64:readFileSync(file('signed-2')).toString('base64'),expected_previous:checkpoints[0].checkpoint,log,key:'ed25519:'+readFileSync(publicKey).toString('hex'),path:JSON.parse(readFileSync(file('consistency')))};
  writeFileSync(file('request'),JSON.stringify(request));
  const witnessSeed=join(keyDir,'witness-seed');writeFileSync(witnessSeed,Buffer.alloc(32,2),{mode:0o600});
  cli('history-witness-public',['export-public-key',witnessSeed,'--output',file('witness-public')]);
  call('witness',['witness','checkpoint','--request',file('request'),'--key',witnessSeed,'--output',file('witness')]);
  const checked=call('witness-verify',['witness','verify',file('witness'),'--request',file('request'),'--public-key',file('witness-public')]);
  if(checked.consistency!=='reproduced_locally'||checked.witness_signature!=='passed'||checked.results.mathematical!=='not_evaluated')throw new Error('witness assurance conflated');
  // An authentic alternate one-entry history must conflict with the selected anchor.
  call('alternate',['log','append',file('0'),'--expect-root',call('empty-inspect',['log','inspect',file('0')]).root,'--expect-size','0','--entry',file('entry-1'),'--output',file('alternate')]);
  call('alternate-checkpoint',['log','checkpoint',file('alternate'),'--output',file('alternate-checkpoint')]);
  call('alternate-sign',['checkpoint','sign',file('alternate-checkpoint'),'--key',seed,'--output',file('alternate-signed')]);
  writeFileSync(file('conflict-request'),JSON.stringify({...request,next_envelope_base64:readFileSync(file('alternate-signed')).toString('base64'),path:[]}));
  cli('history-conflict',['witness','checkpoint','--request',file('conflict-request'),'--key',witnessSeed,'--output',file('rejected-witness')],{exit:2,error:'incompatible_authenticated_checkpoints'});
  return {log,root:state.root,size:3,witness:checked.attestation,publication:'not_performed',independent_operators:0};
}
