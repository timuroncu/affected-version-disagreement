"""Rate-limited, date-windowed NVD API 2.0 collection with raw response caching."""
from __future__ import annotations
import argparse, datetime as dt, gzip, hashlib, json, os, time
from pathlib import Path
from urllib.parse import urlencode
import requests

API='https://services.nvd.nist.gov/rest/json/cves/2.0'
FMT='%Y-%m-%dT%H:%M:%S.000'

def utcnow(): return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat()
def sha(path):
    h=hashlib.sha256()
    with path.open('rb') as f:
        for b in iter(lambda:f.read(1024*1024),b''): h.update(b)
    return h.hexdigest()

def collect(start_date,end_date,outdir):
    start=dt.datetime.combine(dt.date.fromisoformat(start_date),dt.time.min)
    final=dt.datetime.combine(dt.date.fromisoformat(end_date),dt.time.max).replace(microsecond=999000)
    outdir=Path(outdir); (outdir/'pages').mkdir(parents=True,exist_ok=True)
    api_key=os.getenv('NVD_API_KEY'); delay=0.65 if api_key else 6.2
    session=requests.Session(); headers={'User-Agent':'cit507-research-reproducible-study/1.0'}
    if api_key: headers['apiKey']=api_key
    all_records=[]; pages=[]; reqnum=0; cursor=start
    while cursor<=final:
        chunk_end=min(cursor+dt.timedelta(days=119, hours=23, minutes=59, seconds=59, milliseconds=999),final)
        start_s=cursor.strftime(FMT); end_s=chunk_end.strftime(FMT); start_index=0; chunk_total=None
        while chunk_total is None or start_index<chunk_total:
            params={'pubStartDate':start_s,'pubEndDate':end_s,'resultsPerPage':2000,'startIndex':start_index}
            attempt=0
            while True:
                if reqnum: time.sleep(delay)
                reqnum+=1
                try:
                    response=session.get(API,params=params,headers=headers,timeout=90)
                    if response.status_code in (429,503):
                        time.sleep(min(90,6*(2**attempt))); attempt+=1
                        if attempt>5: response.raise_for_status()
                        continue
                    response.raise_for_status(); data=response.json(); break
                except requests.RequestException:
                    if attempt>=5: raise
                    time.sleep(min(90,6*(2**attempt))); attempt+=1
            chunk_total=int(data.get('totalResults',0)); body=response.content
            tag=f'{cursor:%Y%m%d}_{chunk_end:%Y%m%d}_{start_index:07d}'
            p=outdir/'pages'/f'nvd_{tag}.json.gz'
            p.write_bytes(gzip.compress(body,mtime=0))
            pages.append({'path':str(p),'sha256':sha(p),'http_status':response.status_code,'results':len(data.get('vulnerabilities',[])),'total_results':chunk_total,'start_index':start_index,'pub_start':start_s,'pub_end':end_s})
            all_records.extend(data.get('vulnerabilities',[]))
            if chunk_total==0: break
            start_index+=int(data.get('resultsPerPage') or 2000)
        cursor=chunk_end+dt.timedelta(milliseconds=1)
    records_path=outdir/'nvd_cves.jsonl'
    with records_path.open('w',encoding='utf-8') as f:
        for v in all_records: f.write(json.dumps(v,ensure_ascii=False)+'\n')
    manifest={'source':'NVD API 2.0','retrieved_utc':utcnow(),'publication_date_window':[start_date,end_date],
      'nvd_api_key_used':bool(api_key),'request_count':reqnum,'record_count':len(all_records),'pages':pages,
      'records_sha256':sha(records_path)}
    (outdir/'nvd_collection_manifest.json').write_text(json.dumps(manifest,indent=2)+'\n')
    return manifest

if __name__=='__main__':
    ap=argparse.ArgumentParser(); ap.add_argument('--start',default='2021-01-01'); ap.add_argument('--end',default='2025-12-31'); ap.add_argument('--out',default='data/raw/nvd_api2'); a=ap.parse_args()
    print(json.dumps(collect(a.start,a.end,a.out),indent=2))
