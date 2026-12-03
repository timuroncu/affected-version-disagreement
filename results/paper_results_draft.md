# When Vulnerability Databases Disagree: Results draft

The study snapshot began at **2026-12-03T02:33:09+00:00 UTC** for vulnerability disclosure dates 2021-01-01 through 2025-12-31. The GitHub Advisory Database, PyPA Advisory Database, and GitLab legacy advisory repository supplied the original source records. The selected GitLab data is a legacy subset, not full GLAD.

## Sample

The pipeline parsed **23,113** package-advisory rows into **9,567** canonical vulnerability-package keys. **7,335** keys occurred in more than one source. The primary pairwise dataset contains **11,107** source-pair rows; **10,552** were comparable and **555** were not. The registry collector retrieved metadata for **2,619** matched packages; **15** were unavailable at the registry endpoint.
NVD API 2.0 returned **170,006** records in the disclosure window. It identified **17,229** CPE vendor-product combinations, but none had manual npm/PyPI mapping evidence; NVD records were excluded from primary package-level comparisons.

## RQ1: affected-release disagreement

Across **10,552** comparable pairs, sources agreed exactly for **6,728** and disagreed for **3,824 (36.2%; Wilson 95% CI 35.3%–37.2%; vulnerability-package cluster-bootstrap CI 35.0%–37.4%). Mean Jaccard distance was **0.263** (median **0.000**, SD **0.411**, IQR **0.745**, range 0.0–1.0). Mean symmetric difference was **15.56** releases (median 0).

### By source pair

- github|gitlab_legacy: 6,814 comparable; exact agreement 4,612; disagreement 2,202 (32.3%); mean Jaccard 0.257; median Jaccard 0.000; mean symmetric difference 17.29 releases.
- github|pypa: 1,856 comparable; exact agreement 869; disagreement 987 (53.2%); mean Jaccard 0.403; median Jaccard 0.053; mean symmetric difference 16.30 releases.
- gitlab_legacy|pypa: 1,882 comparable; exact agreement 1,247; disagreement 635 (33.7%); mean Jaccard 0.145; median Jaccard 0.000; mean symmetric difference 8.56 releases.

Ecosystem, year, and provenance breakdowns are in `tables/agreement_summary.csv` and `tables/jaccard_summary.csv`; source-pair by ecosystem results are in `tables/source_pair_by_ecosystem.csv`. Two records sharing an upstream GHSA are dependent representations, not independent confirmations. The origin-exclusion sensitivity is reported in `tables/independent_origin_sensitivity.csv`.

## RQ2: associations

The logistic model used clustered standard errors by canonical vulnerability-package key. Its reference categories were GitHub–GitLab and confirmed shared origin. Estimates are associations, not causal effects.

| Logistic predictor | Adjusted odds ratio (95% CI) | Holm-adjusted p |
|---|---:|---:|
| `C(source_pair, Treatment(reference='github|gitlab_legacy'))[T.github|pypa]` | 0.396 (0.310–0.506) | 3.48e-13 |
| `C(source_pair, Treatment(reference='github|gitlab_legacy'))[T.gitlab_legacy|pypa]` | 0.145 (0.109–0.193) | 2.14e-39 |
| `C(provenance_category, Treatment(reference='confirmed_shared_origin'))[T.unknown]` | 0.589 (0.463–0.750) | 1.77e-05 |
| `year_centered` | 0.573 (0.546–0.602) | 5.87e-110 |
| `log_range_complexity` | 2.088 (1.857–2.349) | 5.92e-34 |
| `log_release_union` | 1.147 (1.093–1.203) | 4.66e-08 |
| `mean_cvss` | 0.837 (0.811–0.863) | 6.66e-29 |

The logistic model used **10,298** comparisons, **3,759** disagreement events, and **6,629** clusters. It converged: True; separation suspected: False; design condition number 59.1, maximum VIF 4.47. Fractional-logit coefficients and full diagnostics are in `tables/regression_results.csv` and `tables/model_diagnostics.csv`.

## Limitations

Version-set comparisons require a source record in both databases and a usable affected-range definition. They do not interpret a missing advisory as an explicit empty affected set. The main release universe excludes prereleases and yanked releases; a second policy includes them. Unsupported Git-only OSV ranges and malformed source ranges remain non-comparable. NVD CPE products were not fuzzily mapped to package names. Most PyPA records may derive from NVD feeds and should not be treated as independent origin evidence. The 40-row validation sample has blank human decision fields; manual validation remains outstanding.
