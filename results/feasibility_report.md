# Feasibility report

**Gate decision: passed for descriptive comparisons and parsimonious association models.**

Retrieval snapshot started 2026-12-03T02:33:09+00:00 UTC; registry release metadata was collected for that run. Planned cutoff: 2026-12-02. Actual NVD collection completed 2026-12-03T03:05:21+00:00 UTC.

## Observed sample

Normalized eligible package-advisory rows: **23,113**; unique canonical vulnerability-package keys: **9,567**.
Matched canonical keys in at least two sources: **7,335**. Registry package metadata requests: **2,619 succeeded**, **15 not found or failed**.
Pairwise source comparisons: **11,107**; comparable: **10,552**; non-comparable: **555**.
NVD API 2.0 returned **170,006** records, including **136,426** with CPE matches. **0** mappings were manually verified, so NVD was retained as auxiliary evidence and excluded from primary package-level comparison.

### Source coverage

- github / PyPI: 3,732 distinct advisory IDs, 8,050 package-advisory rows, 4,678 canonical keys.
- github / npm: 2,639 distinct advisory IDs, 3,626 package-advisory rows, 2,903 canonical keys.
- gitlab_legacy / PyPI: 3,925 distinct advisory IDs, 4,935 package-advisory rows, 4,837 canonical keys.
- gitlab_legacy / npm: 3,922 distinct advisory IDs, 4,298 package-advisory rows, 4,168 canonical keys.
- pypa / PyPI: 2,204 distinct advisory IDs, 2,204 package-advisory rows, 2,202 canonical keys.
- Raw source files scanned for github: 38,216.
- Raw source files scanned for pypa: 7,943.
- Raw source files scanned for gitlab_legacy: 20,317.

The legacy GitLab repository is a subset of GLAD and is reported as a legacy representation, not the full GLAD database. PyPA documentation states that much of its data was collected from NVD using heuristic matching and human triage; PyPA is therefore not assumed to be independently curated.

## Feasibility by ecosystem and source pair

- PyPI github|gitlab_legacy: 4,246 comparable, 362 non-comparable; disagreement 38.5%.
- PyPI github|pypa: 1,856 comparable, 30 non-comparable; disagreement 53.2%.
- PyPI gitlab_legacy|pypa: 1,882 comparable, 35 non-comparable; disagreement 33.7%.
- npm github|gitlab_legacy: 2,568 comparable, 128 non-comparable; disagreement 22.2%.

The logistic model had enough outcome variation to fit with source pair, provenance, disclosure year, range complexity, affected-release-union size, and numeric CVSS score. The secondary fractional-logit model also fit. Diagnostics and limitations are in `tables/model_diagnostics.csv`. A source pair identifies its ecosystem in this design, so ecosystem and source-pair indicators are not entered together in the same model.

## Exclusions and caveats

Disclosure-window, unsupported-ecosystem, withdrawn, duplicate, range-parse, and unmapped NVD exclusions are traceable in `../data/processed/excluded_records.csv` (223,268 rows). Parse attempts are in `../data/processed/range_parse_audit.csv`. The primary release policy excludes prereleases and yanked releases; the alternate policy sensitivity is tabulated separately.

The retrieval began on the planned cutoff date in the project time zone (America/Indiana/Indianapolis); the UTC timestamp falls on December 3. Fetched source revisions and collection times are recorded. The study uses source records available at retrieval. Manual validation has not been completed.
