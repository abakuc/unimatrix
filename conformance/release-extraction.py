"""Offline archive controls; never retrieves a real artifact."""
import hashlib,io,json,os,pathlib,stat,subprocess,tempfile,zipfile
script=pathlib.Path('verification/release/extract.py').resolve(); cases=[]
def test(name,entries,accept,digest_wrong=False):
    with tempfile.TemporaryDirectory(prefix='release-extraction-') as temp:
        root=pathlib.Path(temp);(root/'promotion').mkdir();data=io.BytesIO()
        with zipfile.ZipFile(data,'w') as archive:
            for filename,mode in entries:
                item=zipfile.ZipInfo(filename);item.external_attr=mode<<16;archive.writestr(item,b'fixture')
        data=data.getvalue();(root/'fixture.zip').write_bytes(data)
        digest='sha256:'+hashlib.sha256(data).hexdigest()
        (root/'promotion/admission.json').write_text(json.dumps({'artifact':{'id':1,'digest':('sha256:'+'0'*64) if digest_wrong else digest}}))
        gh=root/'gh';gh.write_text('#!/usr/bin/env python3\nimport sys\nsys.stdout.buffer.write(open("fixture.zip","rb").read())\n');gh.chmod(0o700)
        env={**os.environ,'PATH':str(root)+':'+os.environ['PATH']}
        result=subprocess.run(['python3',str(script)],cwd=root,env=env,capture_output=True,timeout=15)
        if (result.returncode==0)!=accept: raise ValueError(name+': '+result.stderr.decode())
        cases.append({'name':name,'matched':True})
test('bounded-regular-entry',[('release-candidate/assets/test',stat.S_IFREG|0o600)],True)
test('wrong-archive-digest',[('release-candidate/assets/test',stat.S_IFREG|0o600)],False,True)
test('parent-traversal',[('release-candidate/../../escape',stat.S_IFREG|0o600)],False)
test('absolute-path',[('/release-candidate/assets/test',stat.S_IFREG|0o600)],False)
test('unexpected-prefix',[('other/test',stat.S_IFREG|0o600)],False)
test('symlink-entry',[('release-candidate/assets/test',stat.S_IFLNK|0o777)],False)
test('device-entry',[('release-candidate/assets/test',stat.S_IFCHR|0o600)],False)
test('too-many-entries',[(f'release-candidate/assets/{i}',stat.S_IFREG|0o600) for i in range(257)],False)
test('duplicate-entry',[('release-candidate/assets/test',stat.S_IFREG|0o600)]*2,False)
result={'source':os.environ.get('GITHUB_SHA'),'cases':cases,'scope':'offline archive fixtures; no production artifact or publication'}
pathlib.Path('evidence').mkdir(exist_ok=True);pathlib.Path('evidence/release-extraction.json').write_text(json.dumps(result)+'\n');print('UNIMATRIX_RELEASE_EXTRACTION '+json.dumps(result))
