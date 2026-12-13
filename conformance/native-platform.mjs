import {glibcRequirements} from '../verification/release/native-platform.mjs';
import {mkdirSync,writeFileSync} from 'node:fs';
const cases=[];
for(const [name,text,rejected] of [
 ['baseline','Name: GLIBC_2.2.5\nName: GLIBC_2.34\nName: GLIBC_2.35',false],
 ['alpha3-regression','Name: GLIBC_2.39',true],['newer-minor','Name: GLIBC_2.36',true],
 ['newer-major','Name: GLIBC_3.0',true],['newer-patch','Name: GLIBC_2.35.1',true],
 ['private-abi','Name: GLIBC_PRIVATE',true],['new-abi','Name: GLIBC_ABI_DT_RELR',true],
 ['missing','Version needs section: none',true],['malformed','Name: GLIBC_2.bad',true],
 ['mixed-newer','Name: GLIBC_2.2.5\nName: GLIBC_2.39',true]
]){let failed=false;try{glibcRequirements(text);}catch{failed=true;}if(failed!==rejected)throw Error(name);cases.push({name,matched:true});}
const result={source:process.env.GITHUB_SHA,cases,scope:'GLIBC release baseline controls; actual ELF and public consumer replay remain separate'};
mkdirSync('evidence',{recursive:true});writeFileSync('evidence/native-platform.json',JSON.stringify(result,null,2)+'\n');console.log('UNIMATRIX_NATIVE_PLATFORM_CONTROLS '+JSON.stringify(result));
