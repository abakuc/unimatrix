// Release ABI qualification, not a claim of compatibility with every Linux host.
import {spawnSync} from 'node:child_process';
import {mkdirSync,writeFileSync} from 'node:fs';
import {pathToFileURL} from 'node:url';
export function glibcRequirements(text){
 const versions=[...new Set([...text.matchAll(/\bName: (GLIBC_[^\s]+)/g)].map(m=>m[1]))].sort();
 if(!versions.length)throw Error('missing qualified dynamic glibc requirements');
 for(const value of versions){
  if(!/^GLIBC_[0-9]+\.[0-9]+(?:\.[0-9]+)?$/.test(value))throw Error('unsupported glibc requirement');
  const [major,minor,patch=0]=value.slice(6).split('.').map(Number);
  if(major>2||(major===2&&(minor>35||(minor===35&&patch>0))))throw Error('requires glibc newer than 2.35');
 }
 return versions;
}
function inspect(binary){
 const r=spawnSync('/usr/bin/readelf',['--version-info',binary],{encoding:'utf8',timeout:10000,maxBuffer:2097152,env:{PATH:'/usr/bin:/bin',LANG:'C'}});
 if(r.status!==0)throw Error('ELF requirement inspection failed');
 return {binary,glibc_requirements:glibcRequirements(r.stdout)};
}
if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href){
 const binaries=process.argv.slice(2);if(binaries.length!==2)throw Error('two release executables required');
 const result={source:process.env.GITHUB_SHA,build_host:'ubuntu-22.04',target:'linux-x86_64',maximum_required_glibc:'2.35',binaries:binaries.map(inspect),scope:'dynamic glibc symbol requirement check; not universal Linux or full supervisor compatibility'};
 mkdirSync('release-evidence',{recursive:true});writeFileSync('release-evidence/native-platform.json',JSON.stringify(result,null,2)+'\n');console.log('UNIMATRIX_NATIVE_PLATFORM '+JSON.stringify(result));
}
