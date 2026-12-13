"""Retrieve curated exact-source example assets on a GitHub runner, without executing them."""
import hashlib, io, json, os, pathlib, re, stat, subprocess, threading, time, zipfile
NAMES={'ledger-original.bundle','ledger-original-request.json','ledger-fork.bundle','ledger-fork-request.json','ledger-demo.json','ledger-LICENSE','ledger-README.txt'}
MAX_ZIP=40*1024*1024

def strict_json(data):
    def pairs(items):
        result={}
        for k,v in items:
            if k in result:raise ValueError('duplicate JSON field')
            result[k]=v
        return result
    return json.loads(data,object_pairs_hook=pairs)

def unpack(data,digest,source):
    if len(data)>MAX_ZIP or 'sha256:'+hashlib.sha256(data).hexdigest()!=digest:
        raise ValueError('ledger artifact digest/size')
    output={}
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        entries=z.infolist()
        if len(entries)!=len(NAMES): raise ValueError('ledger artifact entries')
        for e in entries:
            mode=e.external_attr>>16
            if e.filename not in NAMES or e.filename in output or e.is_dir() or stat.S_IFMT(mode) not in (0,stat.S_IFREG) or e.flag_bits&1:
                raise ValueError('ledger artifact path/type')
            maximum=16*1024*1024 if e.filename.endswith('.bundle') else 65536
            if e.file_size>maximum: raise ValueError('ledger entry limit')
            with z.open(e) as f:
                b=f.read(maximum+1)
            if len(b)!=e.file_size or len(b)>maximum: raise ValueError('ledger entry length')
            output[e.filename]=b
    d=strict_json(output['ledger-demo.json'])
    if set(d)!={'schema','source','run','records','independent_operators','licence','scope'}:raise ValueError('ledger metadata fields')
    if d.get('schema')!='unimatrix.ledger-release.v1' or d.get('source')!=source or d.get('licence')!='MIT' or d.get('independent_operators')!=0:
        raise ValueError('ledger metadata binding')
    records=d.get('records')
    if not isinstance(records,list) or len(records)!=2 or {r.get('name') for r in records}!={'original','fork'}:
        raise ValueError('ledger records')
    for r in records:
        if set(r)!={'name','expected','cleanup','reported_mathematical','implementation','execution_id','bundle_sha256'}:raise ValueError('ledger record fields')
        name=r['name'];request=strict_json(output[f'ledger-{name}-request.json'])
        if r.get('expected')!=request or r.get('cleanup')!='confirmed' or r.get('reported_mathematical')!='passed' or r.get('implementation')!='not_evaluated':
            raise ValueError('ledger result binding')
        if hashlib.sha256(output[f'ledger-{name}.bundle']).hexdigest()!=r.get('bundle_sha256'):
            raise ValueError('ledger bundle hash')
    return output

def api(path):
    return json.loads(subprocess.check_output(['gh','api',path],timeout=30))

def main():
    if os.environ.get('GITHUB_ACTIONS')!='true': raise ValueError('remote qualification only')
    source=os.environ['GITHUB_SHA'];repo='abakuc/unimatrix'
    if not re.fullmatch('[a-f0-9]{40}',source): raise ValueError('source')
    deadline=time.monotonic()+900
    while True:
        runs=api(f'repos/{repo}/actions/workflows/checker-research.yml/runs?head_sha={source}&per_page=100')['workflow_runs']
        runs=[r for r in runs if r['head_sha']==source and r['event'] in ('push','workflow_dispatch') and r['head_repository']['full_name']==repo]
        runs.sort(key=lambda r:r['id'],reverse=True)
        if runs and runs[0]['status']=='completed':
            run=runs[0]
            if run['conclusion']!='success': raise ValueError('latest checker failed')
            break
        if time.monotonic()>=deadline: raise ValueError('checker evidence unavailable')
        time.sleep(10)
    artifacts=api(f"repos/{repo}/actions/runs/{run['id']}/artifacts")['artifacts']
    artifacts=[a for a in artifacts if a['name']==f"portable-ledger-{source}-{run['run_attempt']}" and not a['expired']]
    if len(artifacts)!=1: raise ValueError('ledger artifact unavailable')
    a=artifacts[0]
    if a['size_in_bytes']>MAX_ZIP or not re.fullmatch('sha256:[a-f0-9]{64}',a['digest']):raise ValueError('ledger artifact bound')
    # Stream to a runner-only bounded file; do not allocate unbounded API output.
    path=pathlib.Path('ledger-artifact.zip')
    with path.open('xb') as out:
        process=subprocess.Popen(['gh','api',f"repos/{repo}/actions/artifacts/{a['id']}/zip"],stdout=subprocess.PIPE)
        count=0
        watchdog=threading.Timer(120,process.kill);watchdog.start()
        try:
            while True:
                block=process.stdout.read(65536)
                if not block:break
                count+=len(block)
                if count>MAX_ZIP:raise ValueError('ledger download limit')
                out.write(block)
            if process.wait(timeout=30)!=0:raise ValueError('ledger download failed')
        finally:
            watchdog.cancel()
            if process.poll() is None:process.kill();process.wait()
    files=unpack(path.read_bytes(),a['digest'],source)
    d=json.loads(files['ledger-demo.json'])
    if d.get('run')!=str(run['id']):raise ValueError('ledger run binding')
    out=pathlib.Path('ledger-release');out.mkdir()
    for name,b in files.items(): (out/name).write_bytes(b)
    for name in ('original','fork'):
        result=json.loads(subprocess.check_output(['target/release/unimatrix','prepare-check','--offline',str(out/f'ledger-{name}.bundle'),'--request',str(out/f'ledger-{name}-request.json')],timeout=30))
        if result['results']['integrity']!='passed' or result['results']['mathematical']!='not_evaluated':raise ValueError('ledger integrity scope')
    (out/'ledger-provenance.json').write_text(json.dumps({'source':source,'checker_run':run['id'],'artifact':a['id'],'digest':a['digest'],'scope':'exact-source retrieval and integrity; historical checker result, no new mathematical reproduction'},indent=2)+'\n')
    print('UNIMATRIX_LEDGER_DOWNLOAD '+json.dumps({'source':source,'run':run['id'],'artifact':a['id'],'digest':a['digest'],'files':len(files)}))

if __name__=='__main__':main()
