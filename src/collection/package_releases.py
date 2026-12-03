"""Fetch registry release metadata for matched npm/PyPI packages only."""
from __future__ import annotations
import argparse, concurrent.futures as cf, csv, datetime as dt, json, os, subprocess
from pathlib import Path
from urllib.parse import quote
import requests
from packaging.version import Version, InvalidVersion

def npm_versions(values):
    script="let s='';process.stdin.on('data',d=>s+=d);process.stdin.on('end',()=>{const semver=require('semver');const a=JSON.parse(s);process.stdout.write(JSON.stringify(a.map(v=>({canonical:semver.valid(v),prerelease:semver.prerelease(v)!==null}))));});"
    p=subprocess.run(['node','-e',script],input=json.dumps(values),capture_output=True,text=True,check=True)
    return json.loads(p.stdout)

def get_package(eco,pkg,base_npm,base_pypi,cutoff):
    url=(base_npm+'/'+quote(pkg,safe='') if eco=='npm' else base_pypi+'/'+quote(pkg,safe='')+'/json')
    try:
        r=requests.get(url,headers={'User-Agent':'cit507-research-study/1.0'},timeout=60)
        if r.status_code==404: return [], {'ecosystem':eco,'package':pkg,'status':'not_found','http_status':404,'url':url}
        r.raise_for_status(); data=r.json()
        if eco=='npm':
            versions=data.get('versions',{}); times=data.get('time',{})
            names=list(versions); parsed=npm_versions(names)
            rows=[]
            for v,p in zip(names,parsed):
                stamp=times.get(v); release_day=stamp[:10] if stamp else None
                if release_day and release_day>cutoff: continue
                rows.append({'ecosystem':eco,'package':pkg,'original_version':v,'canonical_version':p['canonical'],
                  'release_date':stamp,'prerelease':p['prerelease'] if p['canonical'] else None,'yanked':False,
                  'unavailable':not bool(p['canonical']),'registry':url,'deprecated':bool(versions[v].get('deprecated'))})
        else:
            rows=[]
            for v,files in data.get('releases',{}).items():
                try: canonical=str(Version(v)); pre=Version(v).is_prerelease or Version(v).is_devrelease
                except InvalidVersion: canonical=None; pre=None
                stamps=[x.get('upload_time_iso_8601') or x.get('upload_time') for x in files if x.get('upload_time_iso_8601') or x.get('upload_time')]
                stamp=min(stamps) if stamps else None
                if stamp and stamp[:10]>cutoff: continue
                rows.append({'ecosystem':eco,'package':pkg,'original_version':v,'canonical_version':canonical,
                  'release_date':stamp,'prerelease':pre,'yanked':bool(files) and all(x.get('yanked',False) for x in files),
                  'unavailable':not bool(files) or not bool(canonical),'registry':url,'deprecated':False})
        return rows, {'ecosystem':eco,'package':pkg,'status':'retrieved','http_status':r.status_code,'release_count':len(rows),'url':url}
    except Exception as e:
        return [], {'ecosystem':eco,'package':pkg,'status':'failed','error':f'{type(e).__name__}: {e}','url':url}

def main():
    ap=argparse.ArgumentParser(); ap.add_argument('--snapshot',required=True); ap.add_argument('--manifest',required=True); ap.add_argument('--workers',type=int,default=4); ap.add_argument('--suffix',default=''); a=ap.parse_args()
    keys=list(csv.DictReader(open(f'data/processed/canonical_vulnerability_packages{a.suffix}.csv',encoding='utf-8')))
    packages=sorted({(r['ecosystem'],r['normalized_package']) for r in keys if int(r['source_count'])>1})
    snap=json.load(open(a.manifest)); cutoff=snap['retrieval_started_utc'][:10]
    config={}
    import yaml
    config=yaml.safe_load(Path('config.yaml').read_text())['sources']
    rows=[]; statuses=[]
    with cf.ThreadPoolExecutor(max_workers=a.workers) as pool:
        futs=[pool.submit(get_package,eco,pkg,config['npm_registry'],config['pypi_registry'],cutoff) for eco,pkg in packages]
        for i,f in enumerate(cf.as_completed(futs),1):
            r,s=f.result(); rows.extend(r); statuses.append(s)
            if i%100==0: print(f'packages_done={i}/{len(packages)} releases={len(rows)}',flush=True)
    Path('data/processed').mkdir(exist_ok=True)
    with open(f'data/processed/package_release_universe{a.suffix}.csv','w',newline='',encoding='utf-8') as f:
        cols=['ecosystem','package','original_version','canonical_version','release_date','prerelease','yanked','unavailable','registry','deprecated']
        w=csv.DictWriter(f,fieldnames=cols); w.writeheader(); w.writerows(rows)
    with open(f'data/processed/package_release_fetch_status{a.suffix}.csv','w',newline='',encoding='utf-8') as f:
        cols=['ecosystem','package','status','http_status','release_count','error','url']; w=csv.DictWriter(f,fieldnames=cols); w.writeheader(); w.writerows(statuses)
    print(json.dumps({'matched_packages':len(packages),'retrieved_packages':sum(x['status']=='retrieved' for x in statuses),'failed_packages':sum(x['status']!='retrieved' for x in statuses),'release_rows':len(rows),'cutoff_date':cutoff},indent=2))
if __name__=='__main__': main()
