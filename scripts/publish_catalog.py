#!/usr/bin/env python3
"""Compile and sign ProjectCatalog. No private keys or tokens belong in this repository."""
import argparse, datetime as dt, hashlib, json, os, pathlib, re, subprocess, sys, tempfile
from urllib.parse import quote
from sign_catalog import validate, PUBLIC_KEY
ROOT = pathlib.Path(__file__).resolve().parents[1]
BASE = 'https://raw.githubusercontent.com/Kayber2/ProjectCatalog/main/'
KNOWN = set(json.loads((ROOT/'legacy-catalog-v4.json').read_text())['projects'][i]['id'] for i in range(len(json.loads((ROOT/'legacy-catalog-v4.json').read_text())['projects']))) | {'darner','coroq','pengvin'}
def dump(obj):
    return (json.dumps(obj, indent=2, ensure_ascii=False)+'\n').encode()
def digest(data): return hashlib.sha256(data).hexdigest()
def checked_name(value):
    return isinstance(value,str) and len(value)<=100 and re.fullmatch(r'[A-Za-z0-9_.-]+',value) and not value.endswith('.') and value.split('.')[0].upper() not in {'CON','PRN','AUX','NUL',*(f'COM{i}' for i in range(1,10)),*(f'LPT{i}' for i in range(1,10))}
def compile_catalog():
    config = json.loads((ROOT/'publication.json').read_text())
    doc = {k:config[k] for k in ['schema_version','catalog_version','generated_at','min_runnerauto_version']}
    projects=[]
    for p in sorted((ROOT/'projects').glob('*/project.json')):
        v=json.loads(p.read_text())
        if p.parent.name!=v['id']: raise ValueError(f'ID mismatch: {p}')
        if v['id'] not in KNOWN:
            x=v.get('portable')
            if not isinstance(x,dict) or set(x)!={'label','executable','gpus','package_sha256','release'}: raise ValueError(f'Unknown adapter: {p}')
            if not checked_name(x['executable']) or not x['executable'].endswith('.exe') or not checked_name(x['release']): raise ValueError('Unsafe executable/release')
            if not isinstance(x['label'],str) or not x['label'].strip() or len(x['label'].encode())>80 or any(ord(c)<32 for c in x['label']): raise ValueError('Invalid label')
            if not x['gpus'] or len(x['gpus'])>3 or any(g not in ('AMD','NVIDIA','Intel') for g in x['gpus']): raise ValueError('Invalid GPU')
            if not re.fullmatch('[0-9a-fA-F]{64}',x['package_sha256']): raise ValueError('Invalid package pin')
            if len(v.get('asset_names',[]))!=1 or not all(checked_name(n) and (n.endswith('.zip') or n==x['executable']) for n in v['asset_names']): raise ValueError('Invalid asset name')
            if v.get('support_assets'): raise ValueError('Portable projects cannot add auxiliary installers')
        elif 'portable' in v: raise ValueError('Cannot replace built-in adapter')
        v['media']=[]
        for role in ('carousel','installed','hero','logo'):
            art=p.parent/'assets'/f'{role}.webp'
            if not art.exists(): continue
            b=art.read_bytes()
            if not (12<=len(b)<=4*1024*1024 and b[:4]==b'RIFF' and b[8:12]==b'WEBP'): raise ValueError(f'Invalid WebP: {art}')
            from PIL import Image
            with Image.open(art) as image:
                if image.format!='WEBP' or max(image.size)>2048: raise ValueError(f'Invalid image dimensions: {art}')
                image.verify()
            v['media'].append(dict(role=role,url=BASE+art.relative_to(ROOT).as_posix(),sha256=digest(b),size=len(b)))
        projects.append(v)
    doc['projects']=projects
    if sum(a['size'] for p in projects for a in p['media'])>180*1024*1024: raise ValueError('Media too large')
    payload=dump(doc);validate(payload)
    return payload
def load_key():
    from cryptography.hazmat.primitives import serialization
    keypath=os.environ.get('RUNNERAUTO_CATALOG_SIGNING_KEY')
    if not keypath: raise ValueError('Set RUNNERAUTO_CATALOG_SIGNING_KEY to your existing private PEM outside the repositories.')
    key=serialization.load_pem_private_key(pathlib.Path(keypath).read_bytes(),password=None)
    if key.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)!=PUBLIC_KEY: raise ValueError('Private key does not match RunnerAuto.')
    return key
def verify(payload,sig):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    Ed25519PublicKey.from_public_bytes(PUBLIC_KEY).verify(bytes.fromhex(sig.decode().strip()),payload)
def atomic(path,b):
    fd,tmp=tempfile.mkstemp(dir=path.parent)
    with os.fdopen(fd,'wb') as f: f.write(b);f.flush();os.fsync(f.fileno())
    os.replace(tmp,path)
def stage_catalog(sign=False):
    payload=compile_catalog(); target=ROOT/'catalog.json';sig=ROOT/'catalog.json.sig'
    if sign:
        if target.exists() and sig.exists():
            old=target.read_bytes();verify(old,sig.read_bytes());a,b=json.loads(old),json.loads(payload)
            if b['catalog_version']<a['catalog_version'] or (b['catalog_version']==a['catalog_version'] and old!=payload): raise ValueError('Increment catalog_version before publishing changes.')
            for p in a['projects']:
                if 'portable' in p:
                    n=next((v for v in b['projects'] if v['id']==p['id']),None)
                    if not n or not n.get('portable') or any(n['portable'][k]!=p['portable'][k] for k in ('executable','gpus')): raise ValueError('Published runtime contract cannot be removed or changed.')
        signature=load_key().sign(payload).hex().encode()+b'\n';verify(payload,signature)
        atomic(target,payload);atomic(sig,signature)
    else:
        atomic(ROOT/'catalog.preview.json',payload)
    print(f"Validated {len(json.loads(payload)['projects'])} projects; {'signed' if sign else 'preview only'}")
def app_manifest():
    config=json.loads((ROOT/'publication.json').read_text()); version=config['app_version']
    if not re.fullmatch(r'\d+\.\d+\.\d+',version): raise ValueError('Invalid app_version')
    tag='v'+version
    release=json.loads(subprocess.check_output(['gh','api',f'repos/Kayber2/RunnerAuto/releases/tags/{tag}']))
    if release.get('draft') or release.get('prerelease') or release.get('tag_name')!=tag: raise ValueError('Only published stable releases')
    assets=[]
    for a in release['assets']:
        n=a['name']
        if n not in ('RunnerAuto-setup-x64.exe','RunnerAuto-setup-x64.msi') and not re.fullmatch(r'RunnerAuto-'+re.escape(version)+r'-Linux-r\d+-x86_64\.run',n): continue
        if a['browser_download_url']!=f'https://github.com/Kayber2/RunnerAuto/releases/download/{tag}/{n}' or not re.fullmatch('sha256:[0-9a-fA-F]{64}',a.get('digest') or '') or not 0<a['size']<=512*1024*1024 or a.get('state')!='uploaded': raise ValueError('Unverified release asset')
        assets.append({k:a[k] for k in ('name','browser_download_url','size','digest')})
    if not any(a['name'].endswith('.exe') or a['name'].endswith('.msi') for a in assets) or not any(a['name'].endswith('.run') for a in assets): raise ValueError('Windows and Linux installers required')
    now=dt.datetime.now(dt.timezone.utc); expiry=(now+dt.timedelta(days=90)).isoformat()
    seq=1
    target=ROOT/'update.json';sig=ROOT/'update.json.sig'
    if target.exists()!=sig.exists(): raise ValueError('Incomplete previous update manifest')
    if target.exists():
        old=target.read_bytes();verify(old,sig.read_bytes());old=json.loads(old)
        if tuple(map(int,version.split('.')))<tuple(map(int,old['tag_name'][1:].split('.'))): raise ValueError('No app downgrade')
        seq=old['sequence']+1
    payload=dump(dict(schema_version=1,sequence=seq,expires_at=expiry,tag_name=tag,prerelease=False,published_at=release['published_at'],assets=assets))
    signature=load_key().sign(payload).hex().encode()+b'\n';verify(payload,signature);atomic(target,payload);atomic(sig,signature)
def main():
    parser=argparse.ArgumentParser();parser.add_argument('action',choices=['preview','sign','app-feed','verify']);args=parser.parse_args()
    if args.action in ('preview','sign'): stage_catalog(args.action=='sign')
    elif args.action=='app-feed': app_manifest()
    else:
        expected=compile_catalog(); actual=(ROOT/'catalog.json').read_bytes()
        if expected!=actual: raise ValueError('Signed catalog differs from project sources')
        verify(actual,(ROOT/'catalog.json.sig').read_bytes())
        if (ROOT/'update.json').exists(): verify((ROOT/'update.json').read_bytes(),(ROOT/'update.json.sig').read_bytes())
        print('Signatures valid')
if __name__=='__main__':
    try: main()
    except Exception as e: print(f'ERROR: {e}',file=sys.stderr);sys.exit(1)
