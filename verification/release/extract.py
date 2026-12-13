"""Bounded remote-only extraction of an exact GitHub candidate artifact."""
import hashlib,json,pathlib,stat,subprocess,zipfile
record=json.loads(pathlib.Path('promotion/admission.json').read_text())
a=record['artifact']; path=pathlib.Path('promotion/candidate.zip')
with path.open('xb') as out:
    subprocess.run(['gh','api',f"repos/abakuc/unimatrix/actions/artifacts/{a['id']}/zip"],stdout=out,check=True,timeout=120)
if path.stat().st_size>268435456 or 'sha256:'+hashlib.sha256(path.read_bytes()).hexdigest()!=a['digest']:
    raise ValueError('artifact digest or size mismatch')
root=pathlib.Path('promotion/extracted');root.mkdir()
with zipfile.ZipFile(path) as archive:
    entries=archive.infolist()
    if len(entries)>256 or sum(e.file_size for e in entries)>1073741824: raise ValueError('archive limits')
    seen=set()
    for e in entries:
        p=pathlib.PurePosixPath(e.filename)
        if p.is_absolute() or not p.parts or p.parts[0] not in ('release-candidate','release-evidence') or any(x in ('..','.') for x in p.parts) or '\\' in e.filename or e.filename in seen:
            raise ValueError('unsafe archive path')
        seen.add(e.filename)
        mode=e.external_attr>>16
        if stat.S_ISLNK(mode) or (stat.S_IFMT(mode) not in (0,stat.S_IFREG,stat.S_IFDIR)) or e.file_size>536870912:
            raise ValueError('unsafe archive entry')
        destination=root.joinpath(*p.parts)
        if e.is_dir(): destination.mkdir(parents=True,exist_ok=True);continue
        destination.parent.mkdir(parents=True,exist_ok=True)
        count=0
        with archive.open(e) as inp, destination.open('xb') as out:
            while True:
                block=inp.read(65536)
                if not block: break
                count+=len(block)
                if count>e.file_size: raise ValueError('archive length')
                out.write(block)
        if count!=e.file_size: raise ValueError('truncated archive')
