"""Adversarial extraction controls, executed only by remote qualification."""
import hashlib,importlib.util,io,json,os,stat,zipfile
if os.environ.get('GITHUB_ACTIONS')!='true':raise RuntimeError('remote qualification only')
spec=importlib.util.spec_from_file_location('ledger','verification/release/ledger-download.py');m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
source='a'*40;records=[];files={}
for name in ('original','fork'):
    bundle=('fixture '+name).encode();expected={'package':name};files[f'ledger-{name}.bundle']=bundle;files[f'ledger-{name}-request.json']=json.dumps(expected).encode()
    records.append({'name':name,'expected':expected,'cleanup':'confirmed','reported_mathematical':'passed','implementation':'not_evaluated','execution_id':'fixture','bundle_sha256':hashlib.sha256(bundle).hexdigest()})
files.update({'ledger-demo.json':json.dumps({'schema':'unimatrix.ledger-release.v1','source':source,'licence':'MIT','independent_operators':0,'records':records,'run':'1','scope':'fixture'}).encode(),'ledger-README.txt':b'fixture','ledger-LICENSE':b'fixture'})
def archive(entries,symlink=None):
    out=io.BytesIO()
    with zipfile.ZipFile(out,'w',zipfile.ZIP_DEFLATED) as z:
        for name,data in entries:
            info=zipfile.ZipInfo(name)
            if name==symlink:info.external_attr=(stat.S_IFLNK|0o777)<<16
            z.writestr(info,data)
    return out.getvalue()
def check(name,entries=None,*,expected=False,digest=None,src=source,symlink=None):
    data=archive(list(files.items()) if entries is None else entries,symlink)
    try:m.unpack(data,digest or 'sha256:'+hashlib.sha256(data).hexdigest(),src);accepted=True
    except (ValueError,KeyError,zipfile.BadZipFile):accepted=False
    if accepted!=expected:raise AssertionError(name)
    cases.append({'name':name,'expected_result_observed':True})
cases=[];check('bounded-extraction',expected=True)
check('wrong-digest',digest='sha256:'+'0'*64);check('wrong-source',src='b'*40)
check('missing-file',list(files.items())[:-1]);check('extra-file',list(files.items())+[('extra',b'')]);check('duplicate-entry',list(files.items())[:-1]+[('ledger-demo.json',files['ledger-demo.json'])])
check('traversal',[('../'+n,b) if n=='ledger-LICENSE' else (n,b) for n,b in files.items()]);check('symlink',symlink='ledger-LICENSE')
check('oversize-metadata',[(n,b'x'*65537 if n=='ledger-README.txt' else b) for n,b in files.items()])
check('modified-bundle',[(n,b'changed' if n=='ledger-fork.bundle' else b) for n,b in files.items()])
for field,value in [('reported_mathematical','failed'),('implementation','passed'),('cleanup','unconfirmed'),('expected',{'package':'wrong'})]:
    d=json.loads(files['ledger-demo.json']);d['records'][0][field]=value
    check('wrong-'+field,[(n,json.dumps(d).encode() if n=='ledger-demo.json' else b) for n,b in files.items()])
check('duplicate-json',[(n,b'{\"source\":\"x\",'+b[1:] if n=='ledger-demo.json' else b) for n,b in files.items()])
print('UNIMATRIX_LEDGER_EXTRACTION '+json.dumps({'source':os.environ['GITHUB_SHA'],'cases':cases,'scope':'curated archive extraction and binding, not mathematical checking'}))
