# Data dictionary

The public repository contains aggregate tables and figures under `results/`. It intentionally omits raw snapshots and row-level processed datasets, which include third-party source claims, GitLab-derived material, and registry release histories. The schemas below describe the local pipeline outputs for reproducibility and audit; they do not imply that the files are present or licensed for redistribution.

## Aggregate comparison and model tables

| File | Grain | Main fields |
|---|---|---|
| `results/tables/agreement_summary.csv` | Summary by configured dimension | Dimension/group labels; comparison count; exact agreements; disagreements; rate and confidence bounds. |
| `results/tables/jaccard_summary.csv` | Summary by configured dimension | Jaccard mean, median, SD, IQR, min/max; symmetric-difference mean/median. |
| `results/tables/source_pair_comparison.csv` | One source pair | Comparable/non-comparable counts; exact agreements; disagreements; disagreement rate; mean and median Jaccard; symmetric difference. |
| `results/tables/source_pair_by_ecosystem.csv` | Source pair × ecosystem | Pair counts, non-comparable counts, and disagreement rate. |
| `results/tables/ecosystem_comparison.csv` | Ecosystem | Counts and disagreement summaries. |
| `results/tables/disclosure_year_comparison.csv` | Disclosure year | Counts and disagreement summaries. |
| `results/tables/provenance_comparison.csv` | Provenance grouping | Counts and disagreement summaries. |
| `results/tables/independent_origin_sensitivity.csv` | Source pair under origin filter | Counts and disagreement rates after excluding confirmed shared-origin comparisons. “Independent” is operationally defined from recorded provenance, not a claim of complete independence. |
| `results/tables/release_policy_sensitivity.csv` | Release policy × group | Comparison counts and disagreement/Jaccard results under primary and alternate release universes. |
| `results/tables/regression_results.csv` | Model × term | Estimate, standard error, confidence limits, p-value, Holm-adjusted p-value, odds ratio where applicable. |
| `results/tables/model_diagnostics.csv` | One model | Sample size, event and cluster counts, convergence, separation, condition number, VIF and residual/leverage diagnostics. |
| `results/tables/model_missingness.csv` | Model covariate | Availability and missingness counts. |
| `results/tables/record_matching_summary.csv` | Matching summary group | Source/equivalence counts and canonical match summaries. |
| `results/tables/source_coverage_summary.csv` | Source × ecosystem | Advisory ID, package-advisory row, and canonical key totals. |
| `results/tables/source_provenance_summary.csv` | Source/provenance group | Counts of provenance categories. |
| `results/tables/source_pair_dependency_matrix.csv` | Source pair | Source overlap/dependency summaries. |
| `results/tables/paper_tables.csv` | Report table output | Selected formatted results for manuscript use. |
| `results/tables/feasibility_by_ecosystem.csv` | Ecosystem and pair | Feasibility counts and rates. |

Exact columns are present in each checked-in CSV. `results/feasibility_report.md` and `results/paper_results_draft.md` summarize the primary estimates and limitations.

## Local row-level outputs (not redistributed)

The following schemas describe generated local files. They may contain advisory IDs, package names, original source ranges, normalized release sets, source paths, or record hashes and should remain local unless all source rights permit publication.

- `data/processed/canonical_advisories.csv` / `.jsonl`: source and advisory IDs, CVE/GHSA aliases, canonical vulnerability ID, ecosystem/package, published/modified/withdrawn dates, provenance, CVSS/CWE/references, original affected representation, relative source path and SHA-256, review status, source metadata.
- `data/processed/canonical_vulnerability_packages.csv`: canonical key, vulnerability identifier, ecosystem, normalized package, number and names of sources, match status.
- `data/processed/pairwise_disagreement.csv`: canonical key, vulnerability/package, source pair, provenance, dates, source ranges, parser outcomes, registry release universe, comparability, exact agreement, disagreement, Jaccard distance and symmetric difference.
- `data/processed/excluded_records.csv`: source, record ID/key, exclusion reason, source path.
- `data/processed/range_parse_audit.csv`: source/advisory/package, parser and original range, normalized representation, releases evaluated, affected release count, parse status/error, source path.
- `data/processed/package_release_universe.csv`: ecosystem/package, original/canonical version, release date, prerelease/yanked/unavailable flags, registry, deprecation status.
- `data/processed/provenance.csv`: canonical key, source pair, provenance category/evidence, upstream reference.
- `data/validation/manual_validation_sample.csv`: 40 selected cases with source range claims, expanded release sets, Jaccard values, and blank manual decision fields. Human validation has not been completed. This file is excluded from publication due to included third-party record-level content.

## Provenance fields

Relative `raw_path` fields identify the source snapshot file used locally; `raw_sha256` records the source-file checksum. Retrieval manifests record repository revisions, API page checksums, timestamps, and counts. Absolute workstation paths and credentials must never be added to public outputs.
