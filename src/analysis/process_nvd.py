"""Summarize auxiliary NVD data without inferring CPE-to-package identity."""
import argparse,csv,gzip,json,re
from collections import defaultdict
from pathlib import Path

def write(path,fields,rows):
 p=Path(path);p.parent.mkdir(parents=True,exist_ok=True)
 with p.open('w',newline='',encoding='utf-8') as f:
  w=csv.DictWriter(f,fieldnames=fields,extrasaction='ignore');w.writeheader();w.writerows(rows)

def walk_matches(o):
 if isinstance(o,dict):
  if 'criteria' in o and str(o['criteria']).startswith('cpe:2.3:'): yield o
  for v in o.values(): yield from walk_matches(v)
 elif isinstance(o,list):
  for v in o: yield from walk_matches(v)

def cpe_parts(criteria):
 m=re.match(r'^cpe:2\.3:([^:]+):([^:]+):([^:]+):',str(criteria))
 return (m.group(1),m.group(2),m.group(3)) if m else ('','','')

def main():
 ap=argparse.ArgumentParser();ap.add_argument('--nvd',required=True);a=ap.parse_args()
 n=0; cpes={}; exclusions=[]; year_counts=defaultdict(int); cve_with_cpe=0
 p=Path(a.nvd)/'nvd_cves.jsonl'
 if not p.exists(): raise SystemExit(f'NVD JSONL not present: {p}')
 for line in p.open(encoding='utf-8'):
  if not line.strip():continue
  root=json.loads(line); c=root.get('cve',root); cve=c.get('id'); n+=1
  pub=str(c.get('published',''))[:4]; year_counts[pub]+=1
  found=list(walk_matches(c.get('configurations',[])))
  if found: cve_with_cpe+=1
  if not found: exclusions.append({'source':'nvd_api2','record_id':cve,'reason':'no CPE version configuration available for package mapping','raw_path':str(p)})
  else: exclusions.append({'source':'nvd_api2','record_id':cve,'reason':'excluded from package-level primary comparison: no manually verified CPE-to-npm/PyPI mapping supplied','raw_path':str(p)})
  for x in found:
   vendor,product,version=cpe_parts(x.get('criteria'))
   key=(vendor,product)
   entry=cpes.setdefault(key,{'cpe_vendor':vendor,'cpe_product':product,'ecosystem':'','package_name':'','mapping_evidence':'No manual product-to-package evidence provided; fuzzy matching prohibited','mapping_confidence':'ambiguous','manual_verification_status':'not_verified','cpe_version_examples':set(),'cve_count':set()})
   entry['cpe_version_examples'].add(version);entry['cve_count'].add(cve)
 rows=[]
 for e in cpes.values():
  e['cpe_version_examples']=';'.join(sorted(e['cpe_version_examples'])[:20]);e['cve_count']=len(e['cve_count']);rows.append(e)
 write('data/processed/nvd_cpe_package_mappings.csv',['cpe_vendor','cpe_product','ecosystem','package_name','mapping_evidence','mapping_confidence','manual_verification_status','cpe_version_examples','cve_count'],rows)
 # Summarize excluded CVEs by reason while preserving the full ID-level exclusion dataset.
 ex_path=Path('data/processed/excluded_records.csv')
 existing=list(csv.DictReader(ex_path.open(encoding='utf-8'))) if ex_path.exists() else []
 seen={(x.get('source'),x.get('record_id'),x.get('reason')) for x in existing}
 exclusions=[x for x in exclusions if (x.get('source'),x.get('record_id'),x.get('reason')) not in seen]
 write(ex_path,['source','record_id','canonical_key','reason','raw_path'],existing+exclusions)
 (Path('data/processed')/'nvd_processing_summary.json').write_text(json.dumps({'nvd_records':n,'records_with_cpe_matches':cve_with_cpe,'unique_vendor_product_pairs':len(cpes),'primary_package_mappings':0,'excluded_records':len(exclusions),'records_by_publication_year':dict(year_counts)},indent=2)+'\n')
 print(json.dumps({'nvd_records':n,'records_with_cpe_matches':cve_with_cpe,'unique_vendor_product_pairs':len(cpes),'primary_package_mappings':0,'excluded_records':len(exclusions)},indent=2))
if __name__=='__main__':main()
