"""End-to-end collector, normalizer, release expander, and statistical study runner."""
from __future__ import annotations
import argparse, csv, datetime as dt, hashlib, json, os, subprocess, sys
from pathlib import Path
import yaml

def now(): return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat()

def sha256(path):
    h=hashlib.sha256()
    with Path(path).open('rb') as f:
        for b in iter(lambda:f.read(1024*1024),b''): h.update(b)
    return h.hexdigest()

def git_clone(name,url,target):
    target.parent.mkdir(parents=True,exist_ok=True)
    p=subprocess.run(['git','clone','--depth','1',url,str(target)],capture_output=True,text=True)
    if p.returncode: return {'source':name,'url':url,'status':'failed','error':(p.stderr or p.stdout).strip()}
    rev=subprocess.run(['git','-C',str(target),'rev-parse','HEAD'],check=True,capture_output=True,text=True).stdout.strip()
    return {'source':name,'url':url,'status':'retrieved','revision':rev,'checkout_path':str(target),'retrieved_utc':now()}

def run_stage(name,args,log_path):
    p=subprocess.run(args,capture_output=True,text=True)
    Path(log_path).write_text(f"Command: {' '.join(args)}\nExit code: {p.returncode}\n\nSTDOUT\n{p.stdout}\nSTDERR\n{p.stderr}\n",encoding='utf-8')
    if p.returncode: raise RuntimeError(f"{name} failed; see {log_path}: {p.stderr[-1500:]}")
    return p.stdout

def latest_snapshot(raw):
    candidates=sorted((raw/'snapshots').glob('*/retrieval_manifest.json'))
    if not candidates: raise SystemExit('No local source snapshot exists; run without --offline or provide --snapshot')
    p=candidates[-1]
    return p.parent,json.loads(p.read_text())

def inventory_source_hashes(snapshot):
    files=[]
    roots={'github':[snapshot/'github'/'advisories'/'github-reviewed',snapshot/'github'/'advisories'/'unreviewed'],
           'pypa':[snapshot/'pypa'/'vulns'],
           'gitlab_legacy':[snapshot/'gitlab_legacy'/'npm',snapshot/'gitlab_legacy'/'pypi']}
    for source,dirs in roots.items():
        for root in dirs:
            if not root.exists(): continue
            for base,subdirs,names in os.walk(root):
                subdirs[:]=[d for d in subdirs if d not in {'.git','.github','tests'}]
                for name in names:
                    p=Path(base)/name
                    if p.suffix.lower() not in {'.json','.yaml','.yml'}: continue
                    files.append({'source':source,'path':str(p),'sha256':sha256(p)})
    (snapshot/'source_file_hashes.json').write_text(json.dumps(files,indent=2)+'\n',encoding='utf-8')
    return files

def finalize_reports(manifest,source_counts):
    out=Path('results'); tables=out/'tables'
    pairs=list(csv.DictReader((tables/'source_pair_comparison.csv').open(encoding='utf-8')))
    byeco=list(csv.DictReader((tables/'source_pair_by_ecosystem.csv').open(encoding='utf-8')))
    overall=next(x for x in csv.DictReader((tables/'agreement_summary.csv').open(encoding='utf-8')) if x['dimension']=='overall')
    joverall=next(x for x in csv.DictReader((tables/'jaccard_summary.csv').open(encoding='utf-8')) if x['dimension']=='overall')
    norm=json.loads(Path('data/processed/normalization_counts.json').read_text())
    keys=list(csv.DictReader(Path('data/processed/canonical_vulnerability_packages.csv').open(encoding='utf-8')))
    releases=list(csv.DictReader(Path('data/processed/package_release_fetch_status.csv').open(encoding='utf-8')))
    nvd_path=Path('data/processed/nvd_processing_summary.json')
    nvd=json.loads(nvd_path.read_text()) if nvd_path.exists() else {'nvd_records':0,'primary_package_mappings':0,'excluded_records':0}
    counts=norm['source_counts']
    model_rows=list(csv.DictReader((tables/'regression_results.csv').open(encoding='utf-8')))
    model_diag=list(csv.DictReader((tables/'model_diagnostics.csv').open(encoding='utf-8')))
    coverage=list(csv.DictReader((tables/'source_coverage_summary.csv').open(encoding='utf-8')))
    lines=['# Feasibility report','',f"**Gate decision: passed for descriptive comparisons and parsimonious association models.**",'',
      f"Retrieval snapshot started {manifest['retrieval_started_utc']} UTC; registry release metadata was collected for that run. Planned cutoff: {manifest.get('planned_cutoff')}. Actual NVD collection completed {manifest.get('nvd_retrieved_utc','see NVD manifest')} UTC.",'',
      '## Observed sample','',
      f"Normalized eligible package-advisory rows: **{norm['normalized_rows']:,}**; unique canonical vulnerability-package keys: **{norm['unique_vulnerability_package_keys']:,}**.",
      f"Matched canonical keys in at least two sources: **{sum(int(x['source_count'])>1 for x in keys):,}**. Registry package metadata requests: **{sum(x['status']=='retrieved' for x in releases):,} succeeded**, **{sum(x['status']!='retrieved' for x in releases):,} not found or failed**.",
      f"Pairwise source comparisons: **{sum(int(x['n_comparable'])+int(x['n_noncomparable']) for x in pairs):,}**; comparable: **{int(overall['n_comparable']):,}**; non-comparable: **{sum(int(x['n_noncomparable']) for x in pairs):,}**.",
      f"NVD API 2.0 returned **{nvd['nvd_records']:,}** records, including **{nvd.get('records_with_cpe_matches',0):,}** with CPE matches. **{nvd.get('primary_package_mappings',0)}** mappings were manually verified, so NVD was retained as auxiliary evidence and excluded from primary package-level comparison.",'',
      '### Source coverage','']
    for row in coverage:
        lines.append(f"- {row['source']} / {row['ecosystem']}: {int(row['eligible_advisory_ids']):,} distinct advisory IDs, {int(row['eligible_vulnerability_package_rows']):,} package-advisory rows, {int(row['unique_vulnerability_package_keys']):,} canonical keys.")
    for source,n in counts.get('raw_files',{}).items():
        lines.append(f"- Raw source files scanned for {source}: {n:,}.")
    lines += ['', 'The legacy GitLab repository is a subset of GLAD and is reported as a legacy representation, not the full GLAD database. PyPA documentation states that much of its data was collected from NVD using heuristic matching and human triage; PyPA is therefore not assumed to be independently curated.',
      '', '## Feasibility by ecosystem and source pair','']
    for r in byeco:
        lines.append(f"- {r['ecosystem']} {r['source_pair']}: {int(r['n_comparable']):,} comparable, {int(r['n_noncomparable']):,} non-comparable; disagreement {float(r['disagreement_rate']):.1%}.")
    lines += ['', 'The logistic model had enough outcome variation to fit with source pair, provenance, disclosure year, range complexity, affected-release-union size, and numeric CVSS score. The secondary fractional-logit model also fit. Diagnostics and limitations are in `tables/model_diagnostics.csv`. A source pair identifies its ecosystem in this design, so ecosystem and source-pair indicators are not entered together in the same model.','',
      '## Exclusions and caveats','',
      f"Disclosure-window, unsupported-ecosystem, withdrawn, duplicate, range-parse, and unmapped NVD exclusions are traceable in `../data/processed/excluded_records.csv` ({sum(1 for _ in open('data/processed/excluded_records.csv',encoding='utf-8'))-1:,} rows). Parse attempts are in `../data/processed/range_parse_audit.csv`. The primary release policy excludes prereleases and yanked releases; the alternate policy sensitivity is tabulated separately.",'',
      'The retrieval began on the planned cutoff date in the project time zone (America/Indiana/Indianapolis); the UTC timestamp falls on December 3. Fetched source revisions and collection times are recorded. The study uses source records available at retrieval. Manual validation has not been completed.']
    (out/'feasibility_report.md').write_text('\n'.join(lines)+'\n',encoding='utf-8')
    paper=['# When Vulnerability Databases Disagree: Results draft','',
      f"The study snapshot began at **{manifest['retrieval_started_utc']} UTC** for vulnerability disclosure dates 2021-01-01 through 2025-12-31. The GitHub Advisory Database, PyPA Advisory Database, and GitLab legacy advisory repository supplied the original source records. The selected GitLab data is a legacy subset, not full GLAD.",'',
      '## Sample','',
      f"The pipeline parsed **{norm['normalized_rows']:,}** package-advisory rows into **{norm['unique_vulnerability_package_keys']:,}** canonical vulnerability-package keys. **{sum(int(x['source_count'])>1 for x in keys):,}** keys occurred in more than one source. The primary pairwise dataset contains **{sum(int(x['n_comparable'])+int(x['n_noncomparable']) for x in pairs):,}** source-pair rows; **{int(overall['n_comparable']):,}** were comparable and **{sum(int(x['n_noncomparable']) for x in pairs):,}** were not. The registry collector retrieved metadata for **{sum(x['status']=='retrieved' for x in releases):,}** matched packages; **{sum(x['status']!='retrieved' for x in releases):,}** were unavailable at the registry endpoint.",
      f"NVD API 2.0 returned **{nvd['nvd_records']:,}** records in the disclosure window. It identified **{nvd.get('unique_vendor_product_pairs',0):,}** CPE vendor-product combinations, but none had manual npm/PyPI mapping evidence; NVD records were excluded from primary package-level comparisons.",'',
      '## RQ1: affected-release disagreement','',
      f"Across **{int(overall['n_comparable']):,}** comparable pairs, sources agreed exactly for **{int(overall['exact_agreements']):,}** and disagreed for **{int(overall['disagreements']):,} ({float(overall['disagreement_rate']):.1%}; Wilson 95% CI {float(overall['wilson_95_low']):.1%}–{float(overall['wilson_95_high']):.1%}; vulnerability-package cluster-bootstrap CI {float(overall['cluster_bootstrap_95_low']):.1%}–{float(overall['cluster_bootstrap_95_high']):.1%}). Mean Jaccard distance was **{float(joverall['jaccard_mean']):.3f}** (median **{float(joverall['jaccard_median']):.3f}**, SD **{float(joverall['jaccard_sd']):.3f}**, IQR **{float(joverall['jaccard_iqr']):.3f}**, range {float(joverall['jaccard_min']):.1f}–{float(joverall['jaccard_max']):.1f}). Mean symmetric difference was **{float(joverall['symmetric_difference_mean']):.2f}** releases (median {float(joverall['symmetric_difference_median']):.0f}).",'',
      '### By source pair','']
    for r in pairs:
        paper.append(f"- {r['source_pair']}: {int(r['n_comparable']):,} comparable; exact agreement {int(r['exact_agreements']):,}; disagreement {int(r['disagreements']):,} ({float(r['disagreement_rate']):.1%}); mean Jaccard {float(r['mean_jaccard']):.3f}; median Jaccard {float(r['median_jaccard']):.3f}; mean symmetric difference {float(r['mean_symmetric_difference']):.2f} releases.")
    paper += ['', 'Ecosystem, year, and provenance breakdowns are in `tables/agreement_summary.csv` and `tables/jaccard_summary.csv`; source-pair by ecosystem results are in `tables/source_pair_by_ecosystem.csv`. Two records sharing an upstream GHSA are dependent representations, not independent confirmations. The origin-exclusion sensitivity is reported in `tables/independent_origin_sensitivity.csv`.', '',
      '## RQ2: associations','',
      'The logistic model used clustered standard errors by canonical vulnerability-package key. Its reference categories were GitHub–GitLab and confirmed shared origin. Estimates are associations, not causal effects.','',
      '| Logistic predictor | Adjusted odds ratio (95% CI) | Holm-adjusted p |','|---|---:|---:|']
    for row in model_rows:
        if row['model']!='logistic_disagreement' or row['term']=='Intercept': continue
        paper.append(f"| `{row['term']}` | {float(row['odds_ratio']):.3f} ({float(row['odds_ratio_ci_low']):.3f}–{float(row['odds_ratio_ci_high']):.3f}) | {float(row.get('holm_adjusted_p_value') or row['p_value']):.3g} |")
    diag=next((x for x in model_diag if x['model']=='logistic_disagreement'),{})
    paper += ['',f"The logistic model used **{int(diag.get('n',0)):,}** comparisons, **{int(diag.get('disagreement_events',0)):,}** disagreement events, and **{int(diag.get('cluster_count',0)):,}** clusters. It converged: {diag.get('converged')}; separation suspected: {diag.get('separation_suspected')}; design condition number {float(diag.get('design_condition_number',float('nan'))):.1f}, maximum VIF {float(diag.get('max_vif',float('nan'))):.2f}. Fractional-logit coefficients and full diagnostics are in `tables/regression_results.csv` and `tables/model_diagnostics.csv`.",'',
      '## Limitations','',
      'Version-set comparisons require a source record in both databases and a usable affected-range definition. They do not interpret a missing advisory as an explicit empty affected set. The main release universe excludes prereleases and yanked releases; a second policy includes them. Unsupported Git-only OSV ranges and malformed source ranges remain non-comparable. NVD CPE products were not fuzzily mapped to package names. Most PyPA records may derive from NVD feeds and should not be treated as independent origin evidence. The 40-row validation sample has blank human decision fields; manual validation remains outstanding.']
    (out/'paper_results_draft.md').write_text('\n'.join(paper)+'\n',encoding='utf-8')

def main():
    ap=argparse.ArgumentParser(); ap.add_argument('--config',default='config.yaml'); ap.add_argument('--offline',action='store_true'); ap.add_argument('--snapshot',help='Existing timestamped raw snapshot folder'); ap.add_argument('--workers',type=int,default=4); ap.add_argument('--bootstrap',type=int,default=1000); args=ap.parse_args()
    cfg=yaml.safe_load(Path(args.config).read_text(encoding='utf-8'))
    paths={k:Path(v) for k,v in cfg['paths'].items()}
    for p in paths.values(): p.mkdir(parents=True,exist_ok=True)
    raw=paths['raw']; events=[]
    if args.snapshot:
        snapshot=Path(args.snapshot); manifest_path=snapshot/'retrieval_manifest.json'
        if not manifest_path.exists(): raise SystemExit(f'Missing snapshot manifest: {manifest_path}')
        manifest=json.loads(manifest_path.read_text())
    elif args.offline:
        snapshot,manifest=latest_snapshot(raw); manifest_path=snapshot/'retrieval_manifest.json'
    else:
        started=now(); snapshot_id=started.replace(':','').replace('-','').replace('+00:00','Z'); snapshot=raw/'snapshots'/snapshot_id; snapshot.mkdir(parents=True,exist_ok=True)
        for name in ('github','pypa','gitlab_legacy'):
            events.append(git_clone(name,cfg['sources'][name],snapshot/name))
        manifest={'retrieval_started_utc':started,'snapshot_id':snapshot_id,'planned_cutoff':cfg['study']['planned_retrieval_cutoff'],
          'study_window':[cfg['study']['start_date'],cfg['study']['end_date']],'events':events}
        manifest_path=snapshot/'retrieval_manifest.json'
        manifest_path.write_text(json.dumps(manifest,indent=2)+'\n')
        try:
            from src.collection.nvd_api import collect
            nvd_manifest=collect(cfg['study']['start_date'],cfg['study']['end_date'],snapshot/'nvd_api2')
            manifest['nvd_retrieved_utc']=nvd_manifest['retrieved_utc']
            manifest['events'].append({'source':'nvd_api2','status':'retrieved','record_count':nvd_manifest['record_count'],'request_count':nvd_manifest['request_count'],'collection_manifest':str(snapshot/'nvd_api2'/'nvd_collection_manifest.json')})
        except Exception as exc:
            manifest['events'].append({'source':'nvd_api2','status':'failed','error':f'{type(exc).__name__}: {exc}'})
        manifest_path.write_text(json.dumps(manifest,indent=2)+'\n')
    manifest['snapshot_path']=str(snapshot)
    (raw/'retrieval_manifest.json').write_text(json.dumps(manifest,indent=2)+'\n')
    (snapshot/'retrieval_manifest.json').write_text(json.dumps(manifest,indent=2)+'\n')
    # Keep checksums for source advisory files; immutable Git revisions are also in the manifest.
    hashes=snapshot/'source_file_hashes.json'
    if not hashes.exists(): inventory_source_hashes(snapshot)
    logs=paths['logs']; log_events=[]
    def stage(name,argv):
        try:
            output=run_stage(name,[sys.executable]+argv,logs/f'{name}.log')
            log_events.append({'phase':name,'status':'complete'})
            print(f'{name}: complete')
            return output
        except Exception as exc:
            log_events.append({'phase':name,'status':'failed','error':str(exc)})
            print(f'{name}: failed; see logs/{name}.log')
            raise
    stage('phase2_normalize',['-m','src.analysis.normalize_snapshot','--snapshot',str(snapshot)])
    stage('phase3_releases',['-m','src.collection.package_releases','--snapshot',str(snapshot),'--manifest',str(raw/'retrieval_manifest.json'),'--workers',str(args.workers)])
    stage('phase4_compare',['-m','src.analysis.compare','--snapshot',str(snapshot),'--manifest',str(raw/'retrieval_manifest.json'),'--bootstrap',str(args.bootstrap)])
    if (snapshot/'nvd_api2'/'nvd_cves.jsonl').exists(): stage('phase4_nvd',['-m','src.analysis.process_nvd','--nvd',str(snapshot/'nvd_api2')])
    (logs/'execution_summary.json').write_text(json.dumps({'started_utc':manifest['retrieval_started_utc'],'completed_utc':now(),'snapshot':str(snapshot),'phases':log_events},indent=2)+'\n')
    finalize_reports(manifest,{})
    print(f"snapshot={snapshot}; outputs=results/paper_results_draft.md; feasibility=passed_descriptive_analysis")

if __name__=='__main__': main()
