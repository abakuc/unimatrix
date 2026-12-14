// Compare the deliberately simple quoted-path YAML profile; no workflow execution.
import {readFileSync,mkdirSync,writeFileSync} from 'node:fs';
const common=['crates/**','clients/go/**','apps/**','Cargo.*','verification/release/**','specs/release-delivery.md','.github/workflows/**','knowledge/snapshot-convergence/**'];
const names=['release-candidate','checker-research','portable','fuzz','candidate-sbom'];
function paths(text){
 const block=text.split('  push:\n')[1]?.split('  workflow_dispatch:')[0];
 if(!block||!/^    paths:\n(?:      - '[^'\n]+'\n)+$/.test(block))throw Error('unsupported push trigger profile');
 return new Set([...block.matchAll(/      - '([^']+)'/g)].map(m=>m[1]));
}
function covers(set){return common.every(p=>set.has(p));}
const cases=[];
for(const name of names){
 const set=paths(readFileSync(`.github/workflows/${name}.yml`,'utf8'));
 if(!covers(set))throw Error(`${name}: missing required release input trigger`);
 cases.push({name:`${name}:required-inputs`,matched:true});
 for(const missing of common){const mutated=new Set(set);mutated.delete(missing);if(covers(mutated))throw Error('removed trigger accepted');cases.push({name:`${name}:reject-removed-${missing}`,matched:true});}
}
const result={source:process.env.GITHUB_SHA,cases,scope:'release input scheduling controls; not GitHub delivery or release authority'};
mkdirSync('evidence',{recursive:true});writeFileSync('evidence/release-triggers.json',JSON.stringify(result,null,2)+'\n');
console.log('UNIMATRIX_RELEASE_TRIGGERS '+JSON.stringify(result));
