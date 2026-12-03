"""Expand advisory ranges over registry release sets and compute reproducible study tables."""
from __future__ import annotations
import argparse, csv, json, math, random
from collections import defaultdict
from pathlib import Path
import numpy as np
import pandas as pd
import warnings
from src.normalization.ranges import affected_set, jaccard

def write_csv(name, rows, fields=None):
    p=Path(name); p.parent.mkdir(parents=True,exist_ok=True)
    if fields is None: fields=list(rows[0]) if rows else ['status','details']
    pd.DataFrame(rows,columns=fields).to_csv(p,index=False)

def norm_date(x): return str(x or '')[:10]
def range_complexity(record):
    d=record.get('affected') or {}
    if d.get('kind')=='gitlab':
        text=str(d.get('range') or '')
        return max(1,text.count('||')+1)+len(__import__('re').findall(r'(?:<=|>=|<|>|==|~=|\^|~|\*)',text))
    rng=d.get('ranges') or []
    return sum(1+len(r.get('events',[])) for r in rng)+len(d.get('versions') or [])
def get_definition(r):
    d=r.get('affected') or {}
    if d.get('kind')=='gitlab':
        rng=d.get('range')
        if not rng: return {'kind':'unsupported','value':{'affected_range':rng,'affected_versions':d.get('versions_text')}}
        return {'kind':'gitlab','value':rng}
    return {'kind':'osv','value':{'affected':[{'versions':d.get('versions',[]),'ranges':d.get('ranges',[])}]}}

def select_latest(records):
    by=defaultdict(list)
    for r in records:
        if r.get('canonical_vulnerability_id') and r.get('ecosystem'):
            k=(r['canonical_vulnerability_id'],r['ecosystem'],r['normalized_package'],r['source'])
            by[k].append(r)
    selected={}; duplicates=[]
    for k,rs in by.items():
        rs=sorted(rs,key=lambda r:(norm_date(r.get('modified')),str(r.get('advisory_id') or '')))
        selected[k]=rs[-1]
        for r in rs[:-1]: duplicates.append({'source':r['source'],'record_id':r.get('advisory_id'),'canonical_key':'|'.join(k[:3]),'reason':'duplicate source record for canonical key; latest modified retained','raw_path':r.get('raw_path')})
    return selected,duplicates

def provenance(a,b):
    # A shared GHSA alias or explicit link to the matching GHSA is direct upstream evidence.
    aa={str(x).upper() for x in (a.get('aliases') or [])}; bb={str(x).upper() for x in (b.get('aliases') or [])}
    shared=aa&bb
    if any(x.startswith('GHSA-') for x in shared): return 'confirmed_shared_origin', 'shared GHSA identifier/alias'
    urls=set(a.get('references') or [])|set(b.get('references') or [])
    aid=a.get('advisory_id',''); bid=b.get('advisory_id','')
    if any('github.com/advisories/'+str(x) in u for x in (aid,bid) for u in urls): return 'confirmed_shared_origin','explicit GitHub advisory URL reference'
    # CVE equality establishes identity, not independent curation.
    return 'unknown','no direct origin evidence in source metadata'

def wilson(x,n):
    if n==0:return (None,None)
    z=1.959963984540054; p=x/n; den=1+z*z/n
    center=(p+z*z/(2*n))/den; half=z*math.sqrt(p*(1-p)/n+z*z/(4*n*n))/den
    return center-half,center+half

def cluster_boot_ci(df,seed=5072026,B=1000):
    # Resample canonical vulnerability-package clusters, retaining all pair rows per sampled cluster.
    keys=df.canonical_key.unique(); groups={k:df.loc[df.canonical_key==k,'disagreement'].to_numpy() for k in keys}
    if len(keys)<2:return (None,None)
    rng=np.random.default_rng(seed); vals=np.empty(B)
    for i in range(B):
        sampled=rng.choice(keys,size=len(keys),replace=True)
        vals[i]=np.concatenate([groups[k] for k in sampled]).mean()
    return tuple(np.quantile(vals,[.025,.975]).tolist())

def main():
    ap=argparse.ArgumentParser(); ap.add_argument('--snapshot',required=True); ap.add_argument('--manifest',required=True); ap.add_argument('--seed',type=int,default=5072026); ap.add_argument('--bootstrap',type=int,default=1000); a=ap.parse_args()
    records=[json.loads(line) for line in open('data/processed/canonical_advisories.jsonl',encoding='utf-8') if line.strip()]
    selected,duplicates=select_latest(records)
    release_df=pd.read_csv('data/processed/package_release_universe.csv',keep_default_na=False)
    release_df['canonical_version']=release_df.canonical_version.replace('',np.nan)
    release_df['prerelease']=release_df.prerelease.astype(str).str.lower().eq('true')
    release_df['yanked']=release_df.yanked.astype(str).str.lower().eq('true')
    release_df['unavailable']=release_df.unavailable.astype(str).str.lower().eq('true')
    cutoff=json.load(open(a.manifest))['retrieval_started_utc'][:10]
    releases={}; release_policy_alt={}
    for (eco,pkg),g in release_df.groupby(['ecosystem','package']):
        usable=g[(g.canonical_version.notna())&(~g.prerelease)&(~g.yanked)&(~g.unavailable)&(g.release_date.astype(str).str[:10]<=cutoff)]
        releases[(eco,pkg)]=sorted(set(usable.canonical_version.astype(str)))
        alt=g[(g.canonical_version.notna())&(~g.unavailable)&(g.release_date.astype(str).str[:10]<=cutoff)]
        release_policy_alt[(eco,pkg)]=sorted(set(alt.canonical_version.astype(str)))
    matches=defaultdict(dict)
    for (vid,eco,pkg,source),r in selected.items(): matches[(vid,eco,pkg)][source]=r
    comparisons=[]; audits=[]; exclusions=duplicates[:]; policy_sensitivity=[]
    for (vid,eco,pkg),smap in matches.items():
        if len(smap)<2: continue
        key='|'.join((vid,eco,pkg)); vers=releases.get((eco,pkg),[])
        parsed={}
        for source,r in smap.items():
            if not vers:
                p={'parse_success':False,'parser':None,'original_range':json.dumps(r.get('affected'),default=str),'normalized_representation':'[]','releases_evaluated':0,'affected_release_count':0,'affected_versions':[],'error':'No parseable non-prerelease, non-yanked registry releases available'}
            else:
                try: p=affected_set(vers,eco,get_definition(r))
                except Exception as exc: p={'parse_success':False,'parser':None,'original_range':json.dumps(r.get('affected'),default=str),'normalized_representation':'[]','releases_evaluated':len(vers),'affected_release_count':0,'affected_versions':[],'error':f'{type(exc).__name__}: {exc}'}
            parsed[source]=(r,p)
            audits.append({'canonical_key':key,'source':source,'advisory_id':r.get('advisory_id'),'ecosystem':eco,'package':pkg,
              'parse_success':p['parse_success'],'parser':p.get('parser'),'original_range':p.get('original_range'),
              'normalized_representation':p.get('normalized_representation'),'releases_evaluated':p.get('releases_evaluated'),
              'affected_release_count':p.get('affected_release_count'),'error':p.get('error'),'raw_path':r.get('raw_path')})
        sources=sorted(parsed)
        altvers=release_policy_alt.get((eco,pkg),[]); altparsed={}
        if altvers:
            for source,r in smap.items():
                try: altparsed[source]=affected_set(altvers,eco,get_definition(r))
                except Exception as exc: altparsed[source]={'parse_success':False,'affected_versions':[],'error':f'{type(exc).__name__}: {exc}'}
        for i,sa in enumerate(sources):
            for sb in sources[i+1:]:
                ra,pa=parsed[sa]; rb,pb=parsed[sb]
                prov,evidence=provenance(ra,rb)
                base={'canonical_key':key,'vulnerability_id':vid,'ecosystem':eco,'package':pkg,'source_a':sa,'source_b':sb,
                  'original_package_a':ra.get('package'),'original_package_b':rb.get('package'),
                  'provenance_category':prov,'provenance_evidence':evidence,'disclosure_year':int(norm_date(ra.get('published'))[:4]),
                  'range_count_a':range_complexity(ra),
                  'range_count_b':range_complexity(rb),
                  'cvss_a':ra.get('cvss'),'cvss_b':rb.get('cvss'),'severity_a':ra.get('severity'),'severity_b':rb.get('severity'),
                  'cwe_a':';'.join(map(str,ra.get('cwe') or [])),'cwe_b':';'.join(map(str,rb.get('cwe') or [])),
                  'original_range_a':pa.get('original_range'),'original_range_b':pb.get('original_range'),
                  'normalized_set_a':json.dumps(pa.get('affected_versions',[])),'normalized_set_b':json.dumps(pb.get('affected_versions',[])),
                  'registry_release_count':len(vers),'parser_a':pa.get('parser'),'parser_b':pb.get('parser'),
                  'parse_success_a':pa.get('parse_success'),'parse_success_b':pb.get('parse_success'),
                  'parse_error_a':pa.get('error'),'parse_error_b':pb.get('error')}
                base['range_complexity']=int(base['range_count_a'])+int(base['range_count_b'])
                base['release_union_count']=len(set(pa.get('affected_versions',[]))|set(pb.get('affected_versions',[])))
                base['severity_pair']=max([x for x in (ra.get('severity'),rb.get('severity')) if x],default='missing')
                if not pa.get('parse_success') or not pb.get('parse_success'):
                    comparisons.append({**base,'comparable':False,'exact_agreement':None,'disagreement':None,'jaccard_distance':None,'symmetric_difference':None,'empty_case':'parse_failure'})
                else:
                    m=jaccard(set(pa['affected_versions']),set(pb['affected_versions']))
                    comparisons.append({**base,**m})
                if sa in altparsed and sb in altparsed and altparsed[sa].get('parse_success') and altparsed[sb].get('parse_success'):
                    altmetric=jaccard(set(altparsed[sa]['affected_versions']),set(altparsed[sb]['affected_versions']))
                    policy_sensitivity.append({'canonical_key':key,'ecosystem':eco,'source_pair':sa+'|'+sb,'provenance_category':prov,
                      'disagreement':altmetric.get('disagreement'),'jaccard_distance':altmetric.get('jaccard_distance'),
                      'symmetric_difference':altmetric.get('symmetric_difference'),'comparable':altmetric['comparable'],
                      'primary_registry_releases':len(vers),'sensitivity_registry_releases':len(altvers)})
    pair_path='data/processed/pairwise_disagreement.csv'; write_csv(pair_path,comparisons)
    write_csv('data/processed/pairwise_disagreement_release_policy_sensitivity.csv',policy_sensitivity)
    write_csv('data/processed/range_parse_audit.csv',audits)
    prior_exclusions=list(csv.DictReader(open('data/processed/excluded_records.csv',encoding='utf-8'))) if Path('data/processed/excluded_records.csv').exists() else []
    range_exclusions=[{'source':r['source'],'record_id':r['advisory_id'],'canonical_key':r['canonical_key'],'reason':'range evaluation failed: '+str(r['error']),'raw_path':r['raw_path']} for r in audits if not r['parse_success']]
    write_csv('data/processed/excluded_records.csv',prior_exclusions+exclusions+range_exclusions,['source','record_id','canonical_key','reason','raw_path'])
    comparable=pd.DataFrame([r for r in comparisons if r.get('comparable')])
    if comparable.empty:
        print('No comparable pair records after range expansion'); return
    comparable['source_pair']=comparable.source_a+'|'+comparable.source_b
    comparable['disagreement']=comparable.disagreement.astype(int)
    comparable['disclosure_year']=comparable.disclosure_year.astype(int)
    summaries=[]
    groupings=[('overall',None),('ecosystem','ecosystem'),('source_pair','source_pair'),('ecosystem_source_pair',['ecosystem','source_pair']),('provenance','provenance_category'),('disclosure_year','disclosure_year')]
    for label,col in groupings:
        groups=[('overall',comparable)] if col is None else comparable.groupby(col,dropna=False)
        for group,g in groups:
            n=len(g); d=int(g.disagreement.sum()); lo,hi=wilson(d,n); blo,bhi=cluster_boot_ci(g,seed=a.seed,B=a.bootstrap)
            js=g.jaccard_distance.astype(float); sd=g.symmetric_difference.astype(float)
            summaries.append({'dimension':label,'group':group,'n_comparable':n,'exact_agreements':int((g.exact_agreement==1).sum()),'disagreements':d,'disagreement_rate':d/n,
              'wilson_95_low':lo,'wilson_95_high':hi,'cluster_bootstrap_95_low':blo,'cluster_bootstrap_95_high':bhi,
              'jaccard_mean':js.mean(),'jaccard_median':js.median(),'jaccard_sd':js.std(ddof=1),'jaccard_iqr':js.quantile(.75)-js.quantile(.25),
              'jaccard_min':js.min(),'jaccard_max':js.max(),'symmetric_difference_mean':sd.mean(),'symmetric_difference_median':sd.median()})
    write_csv('results/tables/agreement_jaccard_summary.csv',summaries)
    write_csv('results/tables/agreement_summary.csv',[{'dimension':x['dimension'],'group':x['group'],'n_comparable':x['n_comparable'],'exact_agreements':x['exact_agreements'],'disagreements':x['disagreements'],'disagreement_rate':x['disagreement_rate'],'wilson_95_low':x['wilson_95_low'],'wilson_95_high':x['wilson_95_high'],'cluster_bootstrap_95_low':x['cluster_bootstrap_95_low'],'cluster_bootstrap_95_high':x['cluster_bootstrap_95_high']} for x in summaries])
    write_csv('results/tables/jaccard_summary.csv',[{'dimension':x['dimension'],'group':x['group'],'n_comparable':x['n_comparable'],'jaccard_mean':x['jaccard_mean'],'jaccard_median':x['jaccard_median'],'jaccard_sd':x['jaccard_sd'],'jaccard_iqr':x['jaccard_iqr'],'jaccard_min':x['jaccard_min'],'jaccard_max':x['jaccard_max'],'symmetric_difference_mean':x['symmetric_difference_mean'],'symmetric_difference_median':x['symmetric_difference_median']} for x in summaries])
    bypair=[]
    for pair,g in comparable.groupby('source_pair'):
        bypair.append({'source_pair':pair,'n_comparable_keys':g.canonical_key.nunique(),'n_comparable':len(g),'n_noncomparable':sum(1 for r in comparisons if r['source_a']+'|'+r['source_b']==pair and not r.get('comparable')),
          'exact_agreements':int(g.exact_agreement.sum()),'disagreements':int(g.disagreement.sum()),'disagreement_rate':g.disagreement.mean(),'mean_jaccard':g.jaccard_distance.mean(),'median_jaccard':g.jaccard_distance.median(),'mean_symmetric_difference':g.symmetric_difference.mean(),'median_symmetric_difference':g.symmetric_difference.median()})
    write_csv('results/tables/source_pair_comparison.csv',bypair)
    bypair_eco=[]
    for (eco,pair),g in comparable.groupby(['ecosystem','source_pair']):
        bypair_eco.append({'ecosystem':eco,'source_pair':pair,'n_comparable':len(g),'n_noncomparable':sum(1 for r in comparisons if r['ecosystem']==eco and r['source_a']+'|'+r['source_b']==pair and not r.get('comparable')),
          'exact_agreements':int(g.exact_agreement.sum()),'disagreements':int(g.disagreement.sum()),'disagreement_rate':g.disagreement.mean(),
          'mean_jaccard':g.jaccard_distance.mean(),'median_jaccard':g.jaccard_distance.median(),'mean_symmetric_difference':g.symmetric_difference.mean(),'median_symmetric_difference':g.symmetric_difference.median()})
    write_csv('results/tables/source_pair_by_ecosystem.csv',bypair_eco)
    write_csv('results/tables/ecosystem_source_pair_comparison.csv',[x for x in summaries if x['dimension']=='ecosystem_source_pair'])
    write_csv('results/tables/ecosystem_comparison.csv',[x for x in summaries if x['dimension']=='ecosystem'])
    write_csv('results/tables/provenance_comparison.csv',[x for x in summaries if x['dimension']=='provenance'])
    write_csv('results/tables/disclosure_year_comparison.csv',[x for x in summaries if x['dimension']=='disclosure_year'])
    sens=pd.DataFrame([r for r in policy_sensitivity if r.get('comparable')])
    sens_summary=[]
    if len(sens):
        sens_summary.append({'dimension':'overall','group':'all','n_comparable':len(sens),'disagreements':int(sens.disagreement.sum()),'disagreement_rate':sens.disagreement.mean(),'mean_jaccard':sens.jaccard_distance.mean(),'median_jaccard':sens.jaccard_distance.median()})
        for dim in ('ecosystem','source_pair'):
            for group,g in sens.groupby(dim): sens_summary.append({'dimension':dim,'group':group,'n_comparable':len(g),'disagreements':int(g.disagreement.sum()),'disagreement_rate':g.disagreement.mean(),'mean_jaccard':g.jaccard_distance.mean(),'median_jaccard':g.jaccard_distance.median()})
    write_csv('results/tables/release_policy_sensitivity.csv',sens_summary)
    independ=comparable[comparable.provenance_category!='confirmed_shared_origin']
    write_csv('results/tables/independent_origin_sensitivity.csv',[{'source_pair':pair,'n_comparable':len(g),'disagreements':int(g.disagreement.sum()),'disagreement_rate':g.disagreement.mean(),'mean_jaccard':g.jaccard_distance.mean(),'median_jaccard':g.jaccard_distance.median()} for pair,g in independ.groupby('source_pair')])
    # Source coverage/matching denominators are record counts, not disagreements.
    rec_counts=defaultdict(set)
    for k,smap in matches.items():
        for s in smap: rec_counts[(s,k[1])].add(k)
    source_coverage=[]
    records_by_source=defaultdict(list)
    for r in records: records_by_source[(r.get('source'),r.get('ecosystem'))].append(r)
    source_raw_counts=json.load(open('data/processed/normalization_counts.json'))['source_counts'].get('raw_files',{})
    for (source,eco),items in sorted(records_by_source.items()):
        ks=rec_counts.get((source,eco),set())
        source_coverage.append({'source':source,'ecosystem':eco,'raw_advisory_files_source_total':source_raw_counts.get(source,source_raw_counts.get(source+'_unreviewed',0)),
          'eligible_advisory_ids':len(set(r.get('advisory_id') for r in items)),'eligible_vulnerability_package_rows':len(items),
          'unique_vulnerability_package_keys':len(ks),'keys_matched_to_any_other_source':sum(len(matches[k])>1 for k in ks)})
    write_csv('results/tables/source_coverage_summary.csv',source_coverage)
    match_rows=[]
    for (eco,pair),g in comparable.groupby(['ecosystem','source_pair']):
        sa,sb=pair.split('|')
        denom_a=sum(1 for k,v in matches.items() if k[1]==eco and sa in v)
        denom_b=sum(1 for k,v in matches.items() if k[1]==eco and sb in v)
        matched_n=sum(1 for k,v in matches.items() if k[1]==eco and sa in v and sb in v)
        match_rows.append({'ecosystem':eco,'source_pair':pair,'matched_vulnerability_package_keys':matched_n,'source_a_keys':denom_a,'source_b_keys':denom_b,'coverage_of_source_a':matched_n/denom_a if denom_a else None,'coverage_of_source_b':matched_n/denom_b if denom_b else None,'comparable_version_pairs':len(g),'noncomparable_version_pairs':sum(1 for r in comparisons if r['source_a']+'|'+r['source_b']==pair and not r.get('comparable'))})
    write_csv('results/tables/record_matching_summary.csv',match_rows)
    # Provenance matrix is a dependence summary, not independent confirmation.
    prov_summary=[]
    for pair,g in comparable.groupby('source_pair'):
        vc=g.provenance_category.value_counts()
        prov_summary.append({'source_pair':pair,**{k:int(vc.get(k,0)) for k in ('confirmed_shared_origin','distinct_documented_origin','unknown')}})
    write_csv('results/tables/source_provenance_summary.csv',prov_summary)
    matrix=[]
    source_names=['github','pypa','gitlab_legacy','nvd']
    for source in source_names:
        row={'source':source}
        for other in source_names:
            if source==other: row[other]='self'
            else:
                pair='|'.join(sorted((source,other)))
                g=comparable[comparable.source_a+'|'+comparable.source_b==pair]
                row[other]=f"{int((g.provenance_category=='confirmed_shared_origin').sum())}/{len(g)}" if len(g) else 'no eligible comparisons'
        matrix.append(row)
    write_csv('results/tables/source_pair_dependency_matrix.csv',matrix)
    fit_models(comparable)
    make_figures(comparable)
    # Manual validation sample stratified by ecosystem, source pair, outcome magnitude, and provenance.
    rng=np.random.default_rng(a.seed); sample=[]
    pool=comparable.copy(); pool['magnitude_stratum']=np.where(pool.jaccard_distance>=pool.jaccard_distance.median(),'high','low')
    strata=list(pool.groupby(['ecosystem','source_pair','magnitude_stratum','provenance_category'],dropna=False))
    each=max(1,40//max(1,len(strata)))
    for _,g in strata:
        take=min(each,len(g));
        if take: sample.extend(g.sample(take,random_state=a.seed).to_dict('records'))
    if len(sample)<40:
        have={r['canonical_key']+'|'+r['source_pair'] for r in sample}
        rest=pool[~pool.apply(lambda x:x.canonical_key+'|'+x.source_pair in have,axis=1)]
        sample.extend(rest.sample(min(40-len(sample),len(rest)),random_state=a.seed).to_dict('records'))
    validation=[]
    for i,r in enumerate(sample[:40],1):
        validation.append({'validation_id':f'V{i:03d}','vulnerability_id':r['vulnerability_id'],'package':r['package'],'ecosystem':r['ecosystem'],'source_a':r['source_a'],'source_b':r['source_b'],
          'original_range_a':r['original_range_a'],'original_range_b':r['original_range_b'],'normalized_set_a':r['normalized_set_a'],'normalized_set_b':r['normalized_set_b'],
          'jaccard_distance':r['jaccard_distance'],'registry_versions':json.dumps(releases.get((r['ecosystem'],r['package']),[])),
          'mapping_evidence':f"exact alias cluster {r['vulnerability_id']} + ecosystem and normalized package match; source package names: {r['original_package_a']} | {r['original_package_b']}",
          'manual_package_match_decision':'','manual_range_interpretation_decision':'','reviewer_notes':''})
    write_csv('data/validation/manual_validation_sample.csv',validation)
    (Path('results')/'paper_results_draft.md').write_text(render_report(comparable,comparisons,summaries,bypair),encoding='utf-8')
    print(json.dumps({'pairwise_rows':len(comparisons),'comparable':len(comparable),'noncomparable':len(comparisons)-len(comparable),'agreement_summary_rows':len(summaries),'validation_n':len(validation)},indent=2))

def render_report(df,all_rows,summaries,pairs):
    overall=next((x for x in summaries if x['dimension']=='overall'),{})
    lines=['# Results draft','',f"The retrieval snapshot started at UTC recorded in `../data/raw/retrieval_manifest.json`. The disclosure window was 2021–2025.",'',
      '## Sample and comparability','',
      f"The normalized dataset contains **{len(df.canonical_key.unique()):,}** canonical vulnerability-package keys with at least one comparable source pair. The pairwise dataset contains **{len(all_rows):,}** comparisons; **{len(df):,}** were comparable and **{len(all_rows)-len(df):,}** were excluded from disagreement estimates due to parse failures, absent release metadata, or unsupported ranges.",'',
      '## Affected-version disagreement','',
      f"Across comparable comparisons, exact affected-release agreement was {overall.get('exact_agreements',0):,}/{overall.get('n_comparable',0):,} ({1-overall.get('disagreement_rate',0):.1%}); disagreement was {overall.get('disagreements',0):,}/{overall.get('n_comparable',0):,} ({overall.get('disagreement_rate',0):.1%}, Wilson 95% CI {overall.get('wilson_95_low',0):.1%}–{overall.get('wilson_95_high',0):.1%}; cluster-bootstrap CI {overall.get('cluster_bootstrap_95_low',0):.1%}–{overall.get('cluster_bootstrap_95_high',0):.1%}). Mean Jaccard distance was {overall.get('jaccard_mean',0):.3f} (median {overall.get('jaccard_median',0):.3f}); mean symmetric difference was {overall.get('symmetric_difference_mean',0):.2f} releases.",'',
      'See `tables/agreement_jaccard_summary.csv` for overall, ecosystem, source-pair, provenance, and year summaries. Source dependence and unsupported-range exclusions are recorded in the pairwise dataset. A comparison between records sharing an upstream advisory is representation agreement, not independent confirmation.','',
      '## Models and manual review','',
      'Regression fitting is gated on the feasibility report and sufficient event counts; inspect `tables/regression_results.csv` and `tables/model_diagnostics.csv`. The generated validation CSV has blank human decision fields; no manual review is claimed.','',
      '## Limitations','',
      'Package releases were evaluated from registry metadata available at retrieval time. Missing timestamps, unparseable versions, yanked releases, and prereleases are reported separately. NVD records are auxiliary without manually supported CPE-to-package mappings. GitLab legacy data is a subset representation, and PyPA provenance may reflect NVD-derived records.']
    lines.extend(['','## Source-pair estimates',''])
    for p in pairs: lines.append(f"- **{p['source_pair']}**: {p['n_comparable']:,} comparable pairs; disagreement {p['disagreement_rate']:.1%}; mean Jaccard {p['mean_jaccard']:.3f}.")
    return '\n'.join(lines)+'\n'

def fit_models(df):
    import statsmodels.api as sm
    import statsmodels.formula.api as smf
    from statsmodels.stats.multitest import multipletests
    from statsmodels.stats.outliers_influence import variance_inflation_factor
    modelrows=[]; diagnostics=[]
    x=df.copy()
    x['year_centered']=pd.to_numeric(x.disclosure_year,errors='coerce')-2023
    x['log_range_complexity']=np.log1p(pd.to_numeric(x.range_complexity,errors='coerce'))
    x['log_release_union']=np.log1p(pd.to_numeric(x.release_union_count,errors='coerce'))
    x['source_pair']=x.source_a+'|'+x.source_b
    # Use numeric CVSS only when source data supplies it; do not convert severity labels to scores.
    cv=x[['cvss_a','cvss_b']].apply(pd.to_numeric,errors='coerce')
    if cv.notna().any().any(): x['mean_cvss']=cv.mean(axis=1,skipna=True)
    else: x['mean_cvss']=np.nan
    terms=['C(source_pair)','C(provenance_category)','year_centered','log_range_complexity','log_release_union']
    if x.mean_cvss.notna().mean()>=.5: terms.append('mean_cvss')
    # Drop categorical levels with fewer than 10 observations before model fitting.
    for col in ('source_pair','provenance_category'):
        counts=x[col].value_counts(); rare=counts[counts<10].index
        x.loc[x[col].isin(rare),col]='other'
    formula="disagreement ~ C(source_pair, Treatment(reference='github|gitlab_legacy')) + C(provenance_category, Treatment(reference='confirmed_shared_origin')) + "+' + '.join(t for t in terms if t not in ('C(source_pair)','C(provenance_category)'))
    events=int(x.disagreement.sum()); k=len(terms)
    for name,outcome,fam in [('logistic_disagreement','disagreement',sm.families.Binomial()),('fractional_logit_jaccard','jaccard_distance',sm.families.Binomial())]:
        try:
            needed=[outcome,'canonical_key','source_pair','provenance_category','year_centered','log_range_complexity','log_release_union']
            if 'mean_cvss' in terms: needed.append('mean_cvss')
            z=x.dropna(subset=needed).copy()
            ev=int(z.disagreement.sum())
            if len(z)<100 or ev<10 or (len(z)-ev)<10 or (name=='logistic_disagreement' and ev<10*k):
                diagnostics.append({'model':name,'status':'not_fit_insufficient_sample_or_events','n':len(z),'disagreement_events':ev,'predictors':k,'event_per_predictor':ev/k if k else None,'formula':formula}); continue
            form=formula if outcome=='disagreement' else formula.replace('disagreement ~','jaccard_distance ~')
            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter('always')
                result=smf.glm(formula=form,data=z,family=fam).fit(maxiter=200)
            robust=result.get_robustcov_results(cov_type='cluster',groups=z.canonical_key) if hasattr(result,'get_robustcov_results') else result
            # GLMResults in recent statsmodels uses _get_robustcov_results, mutating covariance in place.
            if robust is result:
                result._get_robustcov_results(cov_type='cluster',groups=z.canonical_key)
            params=result.params; conf=result.conf_int(); pvals=result.pvalues
            separation=bool((params.abs()>20).any()) or not bool(getattr(result,'converged',True))
            for term,b in params.items():
                lo,hi=conf.loc[term]
                safe_exp=lambda v: math.exp(v) if abs(v)<700 else None
                modelrows.append({'model':name,'term':term,'coefficient':b,'odds_ratio':safe_exp(b) if name=='logistic_disagreement' else None,
                  'ci_low':lo,'ci_high':hi,'odds_ratio_ci_low':math.exp(lo) if name=='logistic_disagreement' else None,
                  'odds_ratio_ci_high':math.exp(hi) if name=='logistic_disagreement' and abs(hi)<700 else None,'p_value':pvals[term],
                  'sample_size':len(z),'disagreement_events':int(z.disagreement.sum()),'cluster_count':z.canonical_key.nunique()})
            max_condition=float(np.linalg.cond(result.model.exog))
            vifs=[]
            for j,name_col in enumerate(result.model.exog_names):
                if name_col=='Intercept': continue
                try: vifs.append(float(variance_inflation_factor(result.model.exog,j)))
                except Exception: pass
            pearson=np.asarray(result.resid_pearson)
            try: influence=result.get_influence(observed=False); high_leverage=int((influence.hat_matrix_diag>2*result.model.exog.shape[1]/len(z)).sum())
            except Exception: high_leverage=None
            diagnostics.append({'model':name,'status':'fit','n':len(z),'disagreement_events':int(z.disagreement.sum()),'predictors':k,
              'event_per_predictor':int(z.disagreement.sum())/k if k else None,'aic':result.aic,'deviance':result.deviance,'pearson_chi2':result.pearson_chi2,
              'converged':getattr(result,'converged',None),'cluster_count':z.canonical_key.nunique(),'formula':form,'separation_suspected':separation,
              'design_condition_number':max_condition,'design_rank':int(np.linalg.matrix_rank(result.model.exog)),'design_columns':result.model.exog.shape[1],
              'max_vif':max(vifs) if vifs else None,
              'pearson_residual_abs_gt_3':int((np.abs(pearson)>3).sum()),'high_leverage_count':high_leverage,
              'warnings':'; '.join(str(w.message) for w in caught)})
        except Exception as exc:
            diagnostics.append({'model':name,'status':'fit_failed','n':len(x),'disagreement_events':events,'predictors':k,'formula':formula,'error':f'{type(exc).__name__}: {exc}'})
    for model in sorted({r['model'] for r in modelrows}):
        idx=[i for i,r in enumerate(modelrows) if r['model']==model and r['term']!='Intercept']
        adjusted=multipletests([modelrows[i]['p_value'] for i in idx],method='holm')[1] if idx else []
        for r in modelrows:
            if r['model']==model and r['term']=='Intercept': r['holm_adjusted_p_value']=None
        for i,p in zip(idx,adjusted): modelrows[i]['holm_adjusted_p_value']=float(p)
    write_csv('results/tables/regression_results.csv',modelrows)
    write_csv('results/tables/model_diagnostics.csv',diagnostics)
    miss=[]
    for col in ('cvss_a','cvss_b','cwe_a','cwe_b','severity_a','severity_b','range_complexity','release_union_count','disclosure_year'):
        vals=x[col] if col in x else pd.Series([np.nan]*len(x))
        miss.append({'variable':col,'n_total':len(x),'n_missing':int(vals.isna().sum()),'missing_fraction':float(vals.isna().mean())})
    write_csv('results/tables/model_missingness.csv',miss)

def make_figures(df):
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt
    import seaborn as sns
    out=Path('results/figures'); out.mkdir(parents=True,exist_ok=True)
    sns.set_theme(style='whitegrid')
    pair=df.assign(source_pair=df.source_a+' vs '+df.source_b).groupby('source_pair').disagreement.agg(['mean','count']).reset_index()
    fig,ax=plt.subplots(figsize=(8,4.8)); sns.barplot(data=pair,x='source_pair',y='mean',color='#496A9F',ax=ax)
    ax.set(xlabel='Source pair',ylabel='Disagreement rate',ylim=(0,1),title='Affected-release set disagreement by source pair'); ax.tick_params(axis='x',rotation=20); fig.tight_layout(); fig.savefig(out/'disagreement_by_source_pair.png',dpi=200); plt.close(fig)
    eco=df.groupby('ecosystem').jaccard_distance.agg(['mean','median','count']).reset_index()
    fig,ax=plt.subplots(figsize=(6,4.5)); sns.barplot(data=eco,x='ecosystem',y='mean',color='#4B8C75',ax=ax); ax.set(xlabel='Ecosystem',ylabel='Mean Jaccard distance',ylim=(0,1),title='Affected-release set distance by ecosystem'); fig.tight_layout(); fig.savefig(out/'jaccard_by_ecosystem.png',dpi=200); plt.close(fig)
    yr=df.groupby('disclosure_year').disagreement.mean().reset_index()
    fig,ax=plt.subplots(figsize=(7,4.5)); sns.lineplot(data=yr,x='disclosure_year',y='disagreement',marker='o',ax=ax); ax.set(xlabel='Disclosure year',ylabel='Disagreement rate',ylim=(0,1),title='Affected-release set disagreement by disclosure year'); fig.tight_layout(); fig.savefig(out/'disagreement_by_year.png',dpi=200); plt.close(fig)

if __name__=='__main__': main()
