from __future__ import annotations
import argparse, csv, json
from pathlib import Path
from collections import defaultdict
from src.analysis.normalize import load_sources

def write_csv(path, fields, rows):
    path.parent.mkdir(parents=True,exist_ok=True)
    with path.open('w',newline='',encoding='utf-8') as f:
        w=csv.DictWriter(f,fieldnames=fields,extrasaction='ignore'); w.writeheader(); w.writerows(rows)

def main():
    ap=argparse.ArgumentParser(); ap.add_argument('--snapshot',required=True); ap.add_argument('--include-unreviewed',action='store_true'); ap.add_argument('--suffix',default=''); a=ap.parse_args()
    rows,counts=load_sources(Path(a.snapshot),a.include_unreviewed)
    valid=[r for r in rows if r.get('canonical_vulnerability_id')]
    bad=[r for r in rows if r.get('parse_error')]
    (Path('data/processed')/f'canonical_advisories{a.suffix}.jsonl').write_text(''.join(json.dumps(r,ensure_ascii=False,default=str)+'\n' for r in valid),encoding='utf-8')
    fieldnames=['source','advisory_id','cve_id','ghsa_id','aliases','canonical_vulnerability_id','ecosystem','package','normalized_package','published','modified','withdrawn','provenance','cvss','cvss_vector','severity','cwe','references','source_metadata','source_url','affected','raw_path','raw_sha256','review_status','github_reviewed_at']
    write_csv(Path(f'data/processed/canonical_advisories{a.suffix}.csv'),fieldnames,valid)
    excluded=list(counts.get('excluded_records',[]))
    excluded += [{'source':r.get('source'),'record_id':r.get('advisory_id'),'reason':r.get('parse_error'),'raw_path':r.get('raw_path')} for r in bad]
    write_csv(Path(f'data/processed/excluded_records{a.suffix}.csv'),['source','record_id','reason','raw_path'],excluded)
    bykey=defaultdict(list)
    for r in valid: bykey[(r['canonical_vulnerability_id'],r['ecosystem'],r['normalized_package'])].append(r)
    mapping=[]
    for (vid,eco,pkg),items in sorted(bykey.items()):
        sources=sorted(set(r['source'] for r in items))
        mapping.append({'canonical_key':'|'.join((vid,eco,pkg)),'vulnerability_id':vid,'ecosystem':eco,'normalized_package':pkg,'source_count':len(sources),'sources':';'.join(sources),'match_status':'matched' if len(sources)>1 else 'single_source'})
    write_csv(Path(f'data/processed/canonical_vulnerability_packages{a.suffix}.csv'),['canonical_key','vulnerability_id','ecosystem','normalized_package','source_count','sources','match_status'],mapping)
    source_counts={k:v for k,v in counts.items() if k!='excluded_records'}
    (Path('data/processed')/f'normalization_counts{a.suffix}.json').write_text(json.dumps({'snapshot':str(a.snapshot),'source_counts':source_counts,'normalized_rows':len(valid),'parse_failures':len(bad),'exclusion_records':len(excluded),'unique_vulnerability_package_keys':len(mapping),'eligible_keys':{eco:sum(x['ecosystem']==eco for x in mapping) for eco in ('npm','PyPI')}},indent=2)+'\n')
    print(json.dumps({'normalized_rows':len(valid),'parse_failures':len(bad),'keys':len(mapping),
      'eligible_advisory_files':counts.get('eligible_advisory_files',{}),
      'exclusions_by_reason':counts.get('exclusions_by_reason',{})},indent=2))
if __name__=='__main__': main()
