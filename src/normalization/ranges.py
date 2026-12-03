"""Ecosystem-aware range evaluation over observed package releases."""
from __future__ import annotations

import json
import subprocess
try:
    from packaging.specifiers import SpecifierSet
    from packaging.version import Version, InvalidVersion
except ImportError:  # Packaging is vendored by pip on some constrained Python installs.
    from pip._vendor.packaging.specifiers import SpecifierSet
    from pip._vendor.packaging.version import Version, InvalidVersion


def npm_satisfies(version: str, expression: str) -> bool:
    """Evaluate npm ranges using node-semver; never use lexical version ordering."""
    script = "const semver=require('semver'); const [v,r]=JSON.parse(process.argv[1]); process.stdout.write(String(semver.satisfies(v,r)));"
    result = subprocess.run(["node", "-e", script, json.dumps([version, expression])], check=True,
                            capture_output=True, text=True)
    return result.stdout == "true"


def npm_satisfies_many(versions: list[str], expression: str) -> list[str]:
    """Batch evaluate a range in one node-semver process (package release sets can be large)."""
    script = "let s='';process.stdin.on('data',d=>s+=d);process.stdin.on('end',()=>{const semver=require('semver');const [vs,r]=JSON.parse(s);process.stdout.write(JSON.stringify(vs.filter(v=>semver.satisfies(v,r))));});"
    result = subprocess.run(["node", "-e", script], input=json.dumps([versions, expression]),
                            check=True, capture_output=True, text=True)
    return json.loads(result.stdout)


def pypi_satisfies(version: str, expression: str) -> bool:
    """Evaluate PEP 440 specifiers with packaging; reject invalid versions visibly."""
    try:
        parsed = Version(version)
        # Gemnasium's documented PEP 440 dialect joins alternative specifier sets with ||.
        return any(parsed in SpecifierSet(clause.strip(), prereleases=True) for clause in str(expression).split("||"))
    except (InvalidVersion, ValueError) as exc:
        raise ValueError(f"PEP 440 parse failed for version={version!r}, range={expression!r}: {exc}") from exc


def _npm_osv_ranges(events):
    ranges=[]; start=None
    for event in events:
        if "introduced" in event:
            start=str(event["introduced"])
        elif "fixed" in event or "limit" in event or "last_affected" in event:
            if start is None: continue
            if "last_affected" in event: expr=f">={start} <={event['last_affected']}"
            else: expr=f">={start} <{event.get('fixed',event.get('limit'))}"
            ranges.append(expr); start=None
    if start is not None: ranges.append(f">={start}")
    return ranges


def osv_set(osv: dict, releases: list[str], ecosystem: str) -> tuple[set[str], str]:
    """Interpret OSV affected.version and introduced/fixed/last_affected events."""
    affected=set(); supported=False; ignored_types=set()
    for item in osv.get("affected", []):
        versions = set(item.get("versions") or [])
        if versions: supported=True
        affected.update(v for v in releases if v in versions)
        for r in item.get("ranges", []):
            if ecosystem.lower() == "npm" and r.get("type") in {"SEMVER", "ECOSYSTEM"}:
                supported=True
                for expr in _npm_osv_ranges(r.get("events", [])):
                    affected.update(npm_satisfies_many(releases, expr))
            elif ecosystem.lower() == "pypi" and r.get("type") in {"ECOSYSTEM", "SEMVER"}:
                supported=True
                parsed={}
                for version in releases:
                    try: parsed[version]=Version(version)
                    except InvalidVersion: continue
                inside = set()
                for event in r.get("events", []):
                    if "introduced" in event:
                        start = str(event["introduced"])
                        inside = {v for v,p in parsed.items() if start == "0" or p >= Version(start)}
                    elif "fixed" in event:
                        inside = {v for v in inside if parsed[v] < Version(str(event["fixed"]))}
                    elif "limit" in event:
                        inside = {v for v in inside if parsed[v] < Version(str(event["limit"]))}
                    elif "last_affected" in event:
                        inside = {v for v in inside if parsed[v] <= Version(str(event["last_affected"]))}
                affected.update(inside)
            elif r.get("type") in {"ECOSYSTEM", "GIT"}:
                ignored_types.add(r.get('type'))
            elif r.get("type") != "SEMVER":
                ignored_types.add(r.get('type'))
    if not supported and ignored_types:
        raise NotImplementedError(f"No registry-version-compatible OSV range; observed types {sorted(ignored_types)}")
    label="OSV schema + ecosystem parser"
    if ignored_types: label+=f" (excluded non-version range types: {','.join(sorted(str(x) for x in ignored_types))})"
    return affected, label


def gitlab_affected(version: str, ecosystem: str, affected_range: str) -> bool:
    """Gemnasium legacy range expression adapter, using ecosystem-native version semantics."""
    if not affected_range:
        raise ValueError("GitLab record has no affected_range")
    expression = str(affected_range).strip()
    if ecosystem.lower() == "npm":
        expression = expression.replace(",", " ")
        return npm_satisfies(version, expression)
    return pypi_satisfies(version, expression)


def affected_set(releases: list[str], ecosystem: str, definition: dict) -> dict:
    """Return affected releases and a fully auditable parse record.

    Supported definitions: {kind: exact|npm|pep440, value: ...}. OSV-shaped data
    may use kind=osv and value=<advisory object>. Unknown source formats fail loudly.
    """
    kind, expr = definition.get("kind"), definition.get("value")
    out, error, parser = [], None, None
    try:
        if kind == "exact":
            parser = "exact-version-membership"
            values = set(expr if isinstance(expr, list) else [expr])
            out = [v for v in releases if v in values]
        elif kind == "npm":
            parser = "node-semver"
            out = npm_satisfies_many(releases, str(expr))
        elif kind == "pep440":
            parser = "packaging.SpecifierSet"
            out = [v for v in releases if pypi_satisfies(v, str(expr))]
        elif kind == "osv":
            parser = "OSV schema + ecosystem parser"
            out, parser = osv_set(expr, releases, ecosystem)
            out = [v for v in releases if v in out]
        elif kind == "gitlab":
            parser = "GitLab Gemnasium legacy range adapter"
            if ecosystem.lower() == "npm":
                out = npm_satisfies_many(releases, str(expr).replace(",", " "))
            else:
                out = [v for v in releases if gitlab_affected(v, ecosystem, expr)]
        else:
            raise NotImplementedError(f"No range adapter registered for kind={kind!r}")
    except Exception as exc:
        error = f"{type(exc).__name__}: {exc}"
    return {"parse_success": error is None, "parser": parser, "original_range": json.dumps(expr, sort_keys=True),
            "normalized_representation": json.dumps(out), "releases_evaluated": len(releases),
            "affected_release_count": len(out), "affected_versions": out, "error": error}


def jaccard(a: set[str], b: set[str]) -> dict:
    if not a and not b:
        return {"comparable": False, "exact_agreement": None, "disagreement": None,
                "jaccard_distance": None, "symmetric_difference": None, "empty_case": "both_empty"}
    union = a | b
    distance = 1 - len(a & b) / len(union)
    return {"comparable": True, "exact_agreement": int(a == b), "disagreement": int(a != b),
            "jaccard_distance": distance, "symmetric_difference": len(a ^ b),
            "empty_case": "one_empty" if not a or not b else "none"}
