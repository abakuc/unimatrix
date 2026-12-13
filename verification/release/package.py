"""Build a flat, inspectable release candidate on a runner, never publish it."""
import hashlib, json, os, pathlib, shutil, subprocess
root=pathlib.Path.cwd(); out=root/'release-candidate'; assets=out/'assets'; assets.mkdir(parents=True)
source=os.environ['GITHUB_SHA']; version='0.1.0-candidate'
def run(*args): return subprocess.check_output(args)
def save(name,data): (assets/name).write_bytes(data)
def copy(source,name): shutil.copyfile(source,assets/name)
copy('target/release/unimatrix','unimatrix-linux-x86_64')
copy('target/release/unimatrix-registry','unimatrix-registry-linux-x86_64')
for name in ['unimatrix_wasm.js','unimatrix_wasm_bg.wasm']: copy('release-bindings/'+name,name)
copy('verification/release/verify.mjs','verify-release.mjs');copy('LICENSE','LICENSE');copy('Cargo.lock','Cargo.lock')
save('source.tar',run('git','archive','--format=tar',source))
save('rustc.txt',run('rustc','-Vv'));save('host-packages.txt',run('dpkg-query','-W','-f=${Package}\t${Version}\t${Architecture}\n'))
save('native-libraries.txt',b'unimatrix\n'+run('ldd','target/release/unimatrix')+b'\nunimatrix-registry\n'+run('ldd','target/release/unimatrix-registry'))
metadata=json.loads(run('cargo','metadata','--locked','--offline','--format-version','1'))
notices=[]; missing=[]; inventory=[]
for p in sorted(metadata['packages'],key=lambda p:(p['name'],p['version'])):
    inventory.append({k:p.get(k) for k in ['name','version','source','license','checksum']})
    if not p.get('source'): continue
    base=pathlib.Path(p['manifest_path']).parent; candidates=[]
    if p.get('license_file'): candidates.append(base/p['license_file'])
    # Upstream v7.2.0 AUTHORS contains the licence grant and copyright notices:
    # https://github.com/r-efi/r-efi/blob/v7.2.0/AUTHORS
    if (p['name'],p['version']) == ('r-efi','7.2.0'): candidates.append(base/'AUTHORS')
    candidates += [q for q in base.iterdir() if q.name.upper().startswith(('LICENSE','LICENCE','COPYING','NOTICE','COPYRIGHT'))]
    texts=[]
    for q in sorted(set(candidates)):
        if q.is_symlink() or not q.is_file() or not q.resolve().is_relative_to(base.resolve()): continue
        if q.stat().st_size>1048576: raise ValueError('oversized third-party notice')
        texts.append(q.name+'\n'+q.read_text(errors='strict'))
    if not texts: missing.append(p['name']+'@'+p['version'])
    notices.append(p['name']+' '+p['version']+' ['+str(p.get('license'))+']\n'+'\n'.join(texts))
save('cargo-dependencies.json',(json.dumps(inventory,indent=2)+'\n').encode())
save('THIRD-PARTY-NOTICES.txt',('\n\n'.join(notices)+'\n').encode())
save('notice-review.json',(json.dumps({'missing_notice_files':missing,'legal_compatibility':'not_established','external_tool_notices':'not_complete'})+'\n').encode())
if missing: raise ValueError('missing third-party licence texts: '+', '.join(missing))
rows=[]
for p in sorted(assets.iterdir()):
    role='native_linux_x86_64' if p.name in ['unimatrix-linux-x86_64','unimatrix-registry-linux-x86_64'] else 'browser_wasm' if p.suffix in ['.js','.wasm'] else 'source_archive' if p.name=='source.tar' else 'metadata'
    data=p.read_bytes(); rows.append({'name':p.name,'role':role,'sha256':'sha256:'+hashlib.sha256(data).hexdigest(),'size':len(data)})
(out/'manifest.json').write_text(json.dumps({'assets':rows,'schema':'unimatrix.release.v1','source':source,'version':version},separators=(',',':')))
