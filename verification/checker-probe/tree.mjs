// Independent implementation of specs/toolchain-installation.md, for conformance.
import {createHash} from 'node:crypto';
import {readdirSync,lstatSync,readlinkSync,openSync,readSync,closeSync} from 'node:fs';
import {join} from 'node:path';
const u32 = n => {const b=Buffer.alloc(4);b.writeUInt32BE(n);return b;};
const u64 = n => {const b=Buffer.alloc(8);b.writeBigUInt64BE(BigInt(n));return b;};
const sized = (h,s) => {const b=Buffer.from(s);h.update(u32(b.length));h.update(b);};
export function treeDigest(root) {
  const entries=[];
  function walk(relative) {
    for(const name of readdirSync(join(root,relative))) {
      const path=relative ? `${relative}/${name}` : name;
      const stat=lstatSync(join(root,path));entries.push({path,stat});
      if(stat.isDirectory())walk(path);
    }
  }
  walk('');entries.sort((a,b)=>Buffer.compare(Buffer.from(a.path),Buffer.from(b.path)));
  const h=createHash('sha256');h.update(Buffer.from('unimatrix\0toolchain-tree\0v1\0'));h.update(u32(entries.length));
  for(const {path,stat} of entries) {
    const type=stat.isSymbolicLink()?'l':stat.isDirectory()?'d':stat.isFile()?'f':null;
    if(!type)throw new Error('unsupported fixture type');
    h.update(type);sized(h,path);h.update(u32(type==='l'?0:stat.mode&0o777));
    if(type==='l')sized(h,readlinkSync(join(root,path)));
    if(type==='f') {
      h.update(u64(stat.size));const f=createHash('sha256'),fd=openSync(join(root,path),'r'),buffer=Buffer.alloc(65536);
      try {let n;while((n=readSync(fd,buffer,0,buffer.length,null))>0)f.update(buffer.subarray(0,n));}
      finally {closeSync(fd);}
      h.update(f.digest());
    }
  }
  return {sha256:h.digest('hex'),entries:entries.length,bytes:entries.filter(e=>e.stat.isFile()).reduce((n,e)=>n+e.stat.size,0)};
}
