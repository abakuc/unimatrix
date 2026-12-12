// Independent recursive tree oracle (Node crypto), exercised through the offline CLI.
import {createHash} from 'node:crypto';
import {mkdtempSync,writeFileSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join,resolve} from 'node:path';
import {spawnSync} from 'node:child_process';
const temp=mkdtempSync(join(tmpdir(),'unimatrix-merkle-')),binary=resolve('target/release/unimatrix');
const hash=b=>createHash('sha256').update(b).digest();
const leaf=b=>hash(Buffer.concat([Buffer.from([0]),b]));
const parent=(a,b)=>hash(Buffer.concat([Buffer.from([1]),a,b]));
const text=b=>'sha256:'+b.toString('hex');
const split=n=>2**Math.floor(Math.log2(n-1));
function root(leaves) {if(!leaves.length)return hash(Buffer.alloc(0));if(leaves.length===1)return leaves[0];const k=split(leaves.length);return parent(root(leaves.slice(0,k)),root(leaves.slice(k)));}
function inclusion(leaves,i) {if(leaves.length===1)return [];const k=split(leaves.length);return i<k?[...inclusion(leaves.slice(0,k),i),root(leaves.slice(k))]:[...inclusion(leaves.slice(k),i-k),root(leaves.slice(0,k))];}
function consistency(leaves,m,known=true) {if(m===leaves.length)return known?[]:[root(leaves)];const k=split(leaves.length);return m<=k?[...consistency(leaves.slice(0,k),m,known),root(leaves.slice(k))]:[...consistency(leaves.slice(k),m-k,false),root(leaves.slice(0,k))];}
const counts={inclusion:0,consistency:0,negative:0},vectors=[];
function call(args,path,exit=0) {
 writeFileSync(join(temp,'path'),JSON.stringify(path.map(text)));
 const r=spawnSync('sudo',['unshare','--net','--','runuser','-u','runner','--',binary,'transparency',...args,'--path',join(temp,'path')],{env:{PATH:'/usr/bin:/bin',LANG:'C.UTF-8'},encoding:'utf8',maxBuffer:65536,timeout:30000});
 if(r.status!==exit)throw new Error(`${args.join(' ')}: ${r.status} ${r.stderr}`);
 if(exit!==0){counts.negative++;return;}
 const out=JSON.parse(r.stdout);
 if(out.merkle!=='passed'||out.checkpoint_authenticity!=='not_evaluated'||out.results.mathematical!=='not_evaluated')throw new Error('Merkle result overstated assurance');
 counts[args[0]]++;return out;
}
try {
 const inputs=Array.from({length:33},(_,i)=>Buffer.from(`entry ${i}`)),leaves=inputs.map(leaf),bad=leaf(Buffer.from('changed'));
 for(const n of [1,2,3,7,8,9,16,17,31,32,33]) {
  const tree=leaves.slice(0,n),r=root(tree);
  for(let i=0;i<n;i++) {
   writeFileSync(join(temp,'leaf'),inputs[i]);const path=inclusion(tree,i);
   const args=['inclusion','--leaf',join(temp,'leaf'),'--index',String(i),'--size',String(n),'--root',text(r)];
   call(args,path);call(args,[...path,bad],2);
   if(path.length)call(args,path.slice(0,-1),2);
   writeFileSync(join(temp,'leaf'),Buffer.from('changed'));call(args,path,2);
   if(i===0)vectors.push({kind:'inclusion',size:n,index:i,leaf:inputs[i].toString('base64'),root:text(r),path:path.map(text)});
  }
  for(let m=1;m<=n;m++) {
   const first=root(tree.slice(0,m)),path=consistency(tree,m);
   const args=['consistency','--first-size',String(m),'--second-size',String(n),'--first-root',text(first),'--second-root',text(r)];
   call(args,path);call(args,[...path,bad],2);
   if(path.length)call(args,path.slice(0,-1),2);
   const wrong=[...args];wrong[6]=text(bad);call(wrong,path,2);
   if(m===Math.ceil(n/2))vectors.push({kind:'consistency',first_size:m,second_size:n,first_root:text(first),second_root:text(r),path:path.map(text)});
  }
 }
 const empty=text(root([])),h=text(leaves[0]);
 const out=call(['consistency','--first-size','0','--second-size','9','--first-root',empty,'--second-root',h],[]);
 if(out.relationship.scope!=='empty_prefix_only')throw new Error('empty prefix overstated');
 call(['consistency','--first-size','0','--second-size','0','--first-root',empty,'--second-root',h],[],2);
 call(['consistency','--first-size','9','--second-size','8','--first-root',h,'--second-root',h],[],2);
 writeFileSync(join(temp,'leaf'),inputs[0]);
 call(['inclusion','--leaf',join(temp,'leaf'),'--index','0','--size','0','--root',h],[],2);
 call(['inclusion','--leaf',join(temp,'leaf'),'--index','1','--size','1','--root',h],[],2);
 call(['inclusion','--leaf',join(temp,'leaf'),'--index','0','--size','1','--root',h.replace('sha256:','sha512:')],[],2);
 // Algebraic large tree of identical leaves; BigInt avoids JS integer truncation.
 const cache=new Map();
 const bigSplit=n=>1n<<BigInt((n-1n).toString(2).length-1);
 function bigRoot(n){if(n===1n)return leaves[0];const key=String(n);if(!cache.has(key)){const k=bigSplit(n);cache.set(key,parent(bigRoot(k),bigRoot(n-k)));}return cache.get(key);}
 function bigPath(n,i){if(n===1n)return [];const k=bigSplit(n);return i<k?[...bigPath(k,i),bigRoot(n-k)]:[...bigPath(n-k,i-k),bigRoot(k)];}
 const max=(1n<<64n)-1n;
 for(const i of [0n,max-1n])call(['inclusion','--leaf',join(temp,'leaf'),'--index',String(i),'--size',String(max),'--root',text(bigRoot(max))],bigPath(max,i));
 const result={source:process.env.GITHUB_SHA,scope:'Merkle relationships only; not checkpoint authenticity or mathematical verification',network_disabled:true,counts,vectors};
 writeFileSync('evidence/merkle.json',JSON.stringify(result,null,2)+'\n');console.log('UNIMATRIX_MERKLE '+JSON.stringify({...result,vectors:undefined}));
} finally {rmSync(temp,{recursive:true,force:true});}
