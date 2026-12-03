"""Add source-specific metadata dictionaries to the canonical flattened tables from raw records."""
import csv,json
from pathlib import Path
import yaml

JSONL=Path('data/processed/canonical_advisories.jsonl')
CSV=Path('data/processed/canonical_advisories.csv')
rows=[json.loads(x) for x in JSONL.read_text(encoding='utf-8').splitlines() if x.strip()]
for r in rows:
    p=Path(r['raw_path'])
    raw=json.loads(p.read_text(encoding='utf-8')) if r['source']=='github' else yaml.safe_load(p.read_text(encoding='utf-8'))
    if r['source'] in {'github','pypa'}: r['source_metadata']=raw.get('database_specific',{})
    else: r['source_metadata']={k:raw.get(k) for k in ('identifier','identifiers','package_slug','date','pubdate','affected_range','affected_versions','fixed_versions','not_impacted','solution','uuid')}
JSONL.write_text(''.join(json.dumps(r,ensure_ascii=False,default=str)+'\n' for r in rows),encoding='utf-8')
fields=['source','advisory_id','cve_id','ghsa_id','aliases','canonical_vulnerability_id','ecosystem','package','normalized_package','published','modified','withdrawn','provenance','cvss','cvss_vector','severity','cwe','references','source_metadata','source_url','affected','raw_path','raw_sha256','review_status','github_reviewed_at']
with CSV.open('w',newline='',encoding='utf-8') as f:
    w=csv.DictWriter(f,fieldnames=fields,extrasaction='ignore');w.writeheader()
    for r in rows:
        o={k:r.get(k) for k in fields}
        for k in ('aliases','cwe','references','source_metadata','affected'): o[k]=json.dumps(o[k],ensure_ascii=False,default=str)
        w.writerow(o)
print(f'enriched_source_metadata_rows={len(rows)}')
