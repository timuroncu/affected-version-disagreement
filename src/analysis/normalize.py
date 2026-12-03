"""Parse original GHSA, PyPA OSV, and GitLab legacy records without discarding raw fields."""
from __future__ import annotations
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import re
import yaml

START = dt.date(2021, 1, 1)
END = dt.date(2025, 12, 31)

def day(value):
    if not value: return None
    try: return dt.date.fromisoformat(str(value)[:10])
    except ValueError: return None

def ecosystem(value):
    v = str(value or "").lower()
    if v in {"npm", "npmjs"}: return "npm"
    if v in {"pypi", "pip", "python"}: return "PyPI"
    return None

def norm_package(name, eco):
    name = str(name or "").strip()
    if eco == "PyPI": return re.sub(r"[-_.]+", "-", name).lower()
    if eco == "npm": return name.lower()
    return name

def ids_from(value):
    ids = []
    if isinstance(value, list):
        for x in value:
            if isinstance(x, str): ids.append(x)
            elif isinstance(x, dict): ids.extend(str(v) for v in x.values() if isinstance(v, str))
    elif isinstance(value, str): ids.append(value)
    return ids

def parse_record(source, path, raw, sensitivity=False):
    out = []
    if source == "github":
        if bool(raw.get("database_specific", {}).get("github_reviewed")) != (not sensitivity): return out
        advisory_id = raw.get("id")
        alias = ids_from(raw.get("aliases"))
        if advisory_id: alias.append(advisory_id)
        published, modified = raw.get("published"), raw.get("modified")
        affected = raw.get("affected", [])
        withdrawn = raw.get("withdrawn")
        provenance = "github_reviewed" if not sensitivity else "github_unreviewed"
    elif source == "pypa":
        advisory_id = raw.get("id")
        alias = ids_from(raw.get("aliases"))
        if advisory_id: alias.append(advisory_id)
        published, modified = raw.get("published"), raw.get("modified")
        affected, withdrawn, provenance = raw.get("affected", []), raw.get("withdrawn"), "pypa_osv"
    else:
        advisory_id = raw.get("identifier") or path.stem
        alias = ids_from(raw.get("identifiers"))
        alias.extend(ids_from(raw.get("aliases")))
        if advisory_id: alias.append(advisory_id)
        published = raw.get("pubdate") or raw.get("date")
        modified = raw.get("date")
        package_slug = raw.get("package_slug", "")
        if "/" in package_slug: eco_raw, pkg = package_slug.split("/", 1)
        else: eco_raw, pkg = path.parts[-3] if len(path.parts) > 2 else "", path.parent.name
        eco = ecosystem(eco_raw)
        if eco and (START <= (day(published) or dt.date.min) <= END):
            out.append({"source": "gitlab_legacy", "advisory_id": advisory_id, "aliases": sorted(set(alias)),
              "ecosystem": eco, "package": pkg, "normalized_package": norm_package(pkg, eco),
              "published": published, "modified": modified, "withdrawn": None, "provenance": provenance_for_gitlab(raw),
              "cvss": cvss_numeric(raw), "cvss_vector": raw.get('cvss_v3') or raw.get('cvss_v4') or raw.get('cvss_v2'), "severity": None, "cwe": raw.get("cwe_ids", []), "references": raw.get("urls", []),
              "source_metadata": {k:raw.get(k) for k in ('identifier','identifiers','package_slug','date','pubdate','affected_range','affected_versions','fixed_versions','not_impacted','solution','uuid')},
              "source_url": source_url(raw), "affected": {"kind": "gitlab", "range": raw.get("affected_range"),
              "versions_text": raw.get("affected_versions"), "fixed_versions": raw.get("fixed_versions", []),
              "not_impacted": raw.get("not_impacted")}, "raw_path": str(path), "raw_sha256": file_hash(path), "review_status": "legacy"})
        return out
    if withdrawn: return out
    published_date = day(published)
    if not published_date or not START <= published_date <= END: return out
    github_reviewed_at = raw.get("database_specific", {}).get("github_reviewed_at") if source == "github" else None
    cve = next((x for x in alias if x.upper().startswith("CVE-")), None)
    ghsa = next((x for x in alias if x.upper().startswith("GHSA-")), None)
    for item in affected:
        pack = item.get("package", {})
        eco = ecosystem(pack.get("ecosystem"))
        if not eco: continue
        pkg = pack.get("name")
        if not pkg: continue
        ranges = item.get("ranges", [])
        out.append({"source": source, "advisory_id": advisory_id, "cve_id": cve, "ghsa_id": ghsa,
          "aliases": sorted(set(alias)), "ecosystem": eco, "package": pkg, "normalized_package": norm_package(pkg, eco),
          "published": published, "modified": modified, "withdrawn": withdrawn,
          "provenance": provenance, "cvss": cvss_numeric(raw), "cvss_vector": next((s.get('score') for s in raw.get('severity',[]) or [] if isinstance(s,dict) and isinstance(s.get('score'),str) and s.get('score').startswith('CVSS:')),None), "severity": severity(raw),
          "source_metadata": raw.get('database_specific',{}),
          "cwe": cwe(raw), "references": refs(raw), "source_url": source_url(raw),
          "affected": {"kind": "osv", "versions": item.get("versions", []), "ranges": ranges},
          "raw_path": str(path), "raw_sha256": file_hash(path), "review_status": provenance,
          "github_reviewed_at": github_reviewed_at})
    return out

def file_hash(path):
    h=hashlib.sha256()
    with path.open("rb") as f:
        for b in iter(lambda:f.read(1024*1024),b""): h.update(b)
    return h.hexdigest()

def cvss_numeric(raw):
    vals=[]; vectors=[]
    for s in raw.get("severity",[]) or []:
        if isinstance(s,dict):
            try:
                v=float(s.get("score"))
                if 0<=v<=10: vals.append(v)
            except (TypeError,ValueError): pass
            if isinstance(s.get('score'),str) and s['score'].startswith('CVSS:'): vectors.append(s['score'])
    for key in ('cvss_v3','cvss_v4','cvss_v2'):
        v=raw.get(key)
        if isinstance(v,str) and v.startswith('CVSS:'): vectors.append(v)
    for vector in vectors:
        try:
            from cvss import CVSS3, CVSS4
            obj=CVSS4(vector) if vector.startswith('CVSS:4') else CVSS3(vector)
            score=float(obj.scores()[0])
            if 0<=score<=10: vals.append(score)
        except Exception: pass
    ds=raw.get("database_specific",{}) or {}
    for key in ("cvss", "cvss_score"):
        try:
            v=float(ds.get(key));
            if 0<=v<=10: vals.append(v)
        except (TypeError,ValueError): pass
    return max(vals) if vals else None

def severity(raw):
    vals=[s.get("type","") for s in raw.get("severity",[]) or [] if isinstance(s,dict)]
    ds=raw.get("database_specific",{}) or {}
    return str(ds.get("severity") or "").upper() or None

def cwe(raw):
    ds=raw.get("database_specific",{}) or {}
    return ds.get("cwe_ids") or raw.get("cwe_ids") or []

def refs(raw): return [r.get("url") for r in raw.get("references",[]) or [] if isinstance(r,dict) and r.get("url")]
def source_url(raw): return next((x for x in refs(raw) if "github.com/advisories/" in x or "nvd.nist.gov/vuln/detail" in x), None)
def provenance_for_gitlab(raw):
    ids=ids_from(raw.get("identifiers"))
    urls=raw.get("urls",[]) or []
    if any("github.com/advisories/" in str(u) for u in urls) or any(x.startswith("GHSA-") for x in ids): return "confirmed_shared_origin_candidate"
    if any(x.startswith("CVE-") for x in ids): return "unknown"
    return "unknown"

def load_sources(snapshot: Path, include_unreviewed=False):
    rows=[]; excluded=[]; counts={"raw_files":{},"eligible_advisory_files":{},"eligible_package_rows":{},"exclusions_by_reason":{}}
    paths=[("github",snapshot/"github"/"advisories"/"github-reviewed",False),
           ("pypa",snapshot/"pypa"/"vulns",False),
           ("gitlab_legacy",snapshot/"gitlab_legacy"/"npm",False),
           ("gitlab_legacy",snapshot/"gitlab_legacy"/"pypi",False)]
    if include_unreviewed: paths.append(("github",snapshot/"github"/"advisories"/"unreviewed",True))
    for source,root,sensitivity in paths:
        n=0; nr=0; eligible_files=0
        count_key=source+("_unreviewed" if sensitivity else "")
        if not root.exists(): counts["raw_files"][count_key]=0; counts["eligible_advisory_files"][count_key]=0; counts["eligible_package_rows"][count_key]=0; continue
        for base, dirs, files in os.walk(root):
            dirs[:] = [d for d in dirs if d not in {".git", ".github", "tests"}]
            if source=='github' and sensitivity:
                rel=Path(base).relative_to(root).parts
                if not rel:
                    dirs[:]=[d for d in dirs if d in {str(y) for y in range(2021,2026)}]
            for name in files:
                p=Path(base)/name
                if source=="github" and p.suffix.lower()!=".json": continue
                if source!="github" and p.suffix.lower() not in {".yaml",".yml"}: continue
                n+=1
                try:
                    data=json.loads(p.read_text()) if source=="github" else yaml.safe_load(p.read_text())
                    if not isinstance(data,dict): continue
                    parsed=parse_record(source,p,data,sensitivity)
                    rows.extend(parsed); nr+=len(parsed)
                    if parsed: eligible_files+=1
                    else:
                        if source in {'github','pypa'}:
                            pub=data.get('published'); withdrawn=data.get('withdrawn')
                            ecos={ecosystem((x.get('package') or {}).get('ecosystem')) for x in data.get('affected',[]) if isinstance(x,dict)}
                        else:
                            pub=data.get('pubdate') or data.get('date'); withdrawn=None; ecos={ecosystem(p.parent.parent.name)}
                        if withdrawn: reason='withdrawn advisory'
                        elif not (ecos & {'npm','PyPI'}): reason='no supported npm/PyPI affected package'
                        elif not day(pub) or not START <= day(pub) <= END: reason='disclosure date outside 2021-01-01..2025-12-31 or missing'
                        else: reason='no eligible affected package row after source normalization'
                        excluded.append({'source':source,'record_id':data.get('id') or data.get('identifier') or p.stem,'reason':reason,'raw_path':str(p)})
                except Exception as e:
                    rows.append({"source":source,"raw_path":str(p),"parse_error":f"{type(e).__name__}: {e}","ecosystem":None})
        counts["raw_files"][count_key]=counts["raw_files"].get(count_key,0)+n
        counts["eligible_advisory_files"][count_key]=counts["eligible_advisory_files"].get(count_key,0)+eligible_files
        counts["eligible_package_rows"][count_key]=counts["eligible_package_rows"].get(count_key,0)+nr
    # Canonical ID alias components are scoped to ecosystem + normalized package.
    parent=list(range(len(rows)))
    def find(x):
        while parent[x]!=x: parent[x]=parent[parent[x]]; x=parent[x]
        return x
    seen={}
    for i,r in enumerate(rows):
        if not r.get("ecosystem") or r.get("parse_error"): continue
        scope=(r["ecosystem"],r["normalized_package"])
        for alias in r.get("aliases",[]) or []:
            k=scope+(str(alias).upper(),)
            if k in seen:
                a,b=find(i),find(seen[k]); parent[a]=b
            else: seen[k]=i
    groups={}
    for i,r in enumerate(rows):
        if not r.get("ecosystem") or r.get("parse_error"): continue
        root=find(i); groups.setdefault(root,[]).append(i)
    for members in groups.values():
        allids=[str(a) for i in members for a in rows[i].get("aliases",[]) or []]
        canonical=next((x.upper() for x in allids if x.upper().startswith("CVE-")),None) or next((x.upper() for x in allids if x.upper().startswith("GHSA-")),None) or sorted(allids)[0]
        for i in members: rows[i]["canonical_vulnerability_id"]=canonical
    counts['excluded_records']=excluded
    counts['exclusions_by_reason']={reason:sum(x['reason']==reason for x in excluded) for reason in sorted({x['reason'] for x in excluded})}
    return rows,counts

