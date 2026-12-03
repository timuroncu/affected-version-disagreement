# Cross-Source Affected-Version Inconsistency Analysis

**A reproducible measurement study of affected-version inconsistencies across open-source vulnerability advisories.** This is a proposed and ongoing research study of npm and PyPI advisories disclosed from 2021 through 2025. The 40-case manual validation is pending; the current results are automated and have not been human-validated.

## Motivation

Package advisories often describe vulnerable versions using different range formats and may disagree about which releases are affected. These differences can change the results of software composition analysis and downstream remediation decisions. This project compares the release sets implied by matched advisory records across source databases, with an explicit record of source provenance and version parsing decisions.

## Research questions

1. How often do matched advisory sources disagree on the affected release set for the same vulnerability-package pair, and how large are those differences?
2. How are disagreement and set distance associated with source pair, provenance, disclosure year, range complexity, release-universe size, and CVSS score?

## Scope and unit of analysis

- **Ecosystems:** npm and PyPI.
- **Disclosure window:** 2021-01-01 through 2025-12-31.
- **Unit:** a canonical vulnerability-package pair (one vulnerability associated with one normalized package in one ecosystem).
- **Comparison row:** one pair of source records for the same canonical vulnerability-package key. A key can contribute more than one source-pair comparison.

The analysis includes a comparison only when both sources have a matched advisory record and usable version claims. A missing advisory is not treated as an explicit claim that no versions are affected.

## Data sources

- [GitHub Advisory Database](https://github.com/github/advisory-database): reviewed records are primary; unreviewed records were inspected separately.
- [PyPA Advisory Database](https://github.com/pypa/advisory-database): OSV-format Python package advisories.
- [GitLab Gemnasium advisory database](https://gitlab.com/gitlab-org/security-products/gemnasium-db): the historical legacy repository used in this study, not the complete GitLab Advisory Database.
- [NVD CVE API 2.0](https://nvd.nist.gov/developers/vulnerabilities): retrieved as an auxiliary source.
- npm and PyPI package registries: release versions and release metadata used to expand affected ranges into observed release sets.

**Data rights constrain redistribution and reproduction.** The GitLab legacy database terms prohibit downloading, copying, or electronically storing its content. Consequently, this public project does not include GitLab source records, row-level comparisons, or the local validation sample containing those records. The full three-source result can be reported in aggregate, but reproducing its GitLab comparisons requires written authorization or an authorized alternative source. See [DATA_SOURCES.md](DATA_SOURCES.md). The code and documentation do not grant rights to third-party data.

NVD records were not included in primary package-level comparisons because the CPE vendor-product entries had no manually verified npm/PyPI package mappings. No fuzzy CPE-to-package mapping was used.

## Matching and version normalization

Records are filtered by disclosure/publication date and ecosystem. Package identifiers are normalized within their ecosystem (npm names to lowercase; Python names using PEP 503 normalization). Advisory aliases are used to link records, with ecosystem and normalized package identity required for a canonical vulnerability-package match. The pipeline retains the source IDs, original range claims, provenance evidence, raw-record hashes, and parser outcomes in local outputs.

Affected ranges are interpreted with ecosystem-aware semantics:

- npm versions and ranges use the Node `semver` implementation.
- PyPI versions use Python's `packaging` implementation and PEP 440 semantics.
- OSV introduced/fixed/last-affected events and GitLab-style alternatives are translated using those ecosystem rules. Unsupported Git-only ranges and malformed expressions are marked non-comparable rather than guessed.

Each source's range is expanded over the package's registry releases. The primary release universe excludes prereleases and yanked releases; a separate sensitivity analysis includes them when the registry metadata supports that choice.

## Outcomes and statistical methods

For source release sets \(A\) and \(B\), exact agreement is \(A=B\). The Jaccard distance is:

\[
 d_J(A,B)=1-\frac{|A\cap B|}{|A\cup B|}
\]

For example, if source A marks `{1.0, 1.1, 1.2}` affected and source B marks `{1.1, 1.2, 1.3}`, the intersection has 2 releases and the union has 4, so the Jaccard distance is `1 - 2/4 = 0.5`. A distance of zero means identical sets; one means disjoint sets (with empty-set behavior handled explicitly by the implementation). The analysis also reports the symmetric difference, `|A △ B|`, as a count of releases on which claims differ.

The main outcome summaries include exact agreement, disagreement rate, Wilson confidence intervals, vulnerability-package cluster-bootstrap intervals, Jaccard summaries, and symmetric-difference summaries. Comparisons are summarized overall and by ecosystem, source pair, provenance, and disclosure year. Association models use logistic regression with standard errors clustered by canonical vulnerability-package key and a secondary fractional-logit model. Logistic predictors include source pair, provenance, centered year, range complexity, release-union size, and mean CVSS when available. P-values are Holm-adjusted. These are observational associations, not causal effects; the source-pair category identifies ecosystem in this design, so both are not entered as separate model predictors.

## Findings from the current run

- 23,113 normalized package-advisory rows represented 9,567 canonical vulnerability-package keys; 7,335 keys occurred in at least two sources.
- The primary comparison output contains 11,107 source-pair rows: 10,552 comparable and 555 non-comparable.
- **3,824 of 10,552 comparable pairs disagreed (36.2%)**. The Wilson 95% interval is 35.3%–37.2%; the vulnerability-package cluster-bootstrap interval is 35.0%–37.4%.
- Mean Jaccard distance was 0.263 (median 0.000); mean symmetric difference was 15.56 releases (median 0).
- Crude disagreement was 40.8% for PyPI comparisons and 22.2% for npm comparisons. By source pair, it was 32.3% for GitHub–GitLab, 53.2% for GitHub–PyPA, and 33.7% for GitLab–PyPA.
- The adjusted logistic model used 10,298 comparisons with non-missing model covariates and converged. Its conditional odds ratios and diagnostics are in [`results/tables/regression_results.csv`](results/tables/regression_results.csv) and [`results/tables/model_diagnostics.csv`](results/tables/model_diagnostics.csv).

These are the calculated results from the current snapshot, not validated estimates. See the [feasibility report](results/feasibility_report.md), [results draft](results/paper_results_draft.md), [tables](results/tables/), and [figures](results/figures/). The 40-case manual validation is not complete, and no human decisions are recorded.

## Limitations

- Source coverage and the requirement for a matching, parseable pair select which advisories can be compared; findings do not represent every vulnerability or every source record.
- The GitLab source used is a legacy subset. Its terms also prevent redistribution of its content, so row-level data and the validation sample are not part of this public repository.
- PyPA documents that much of its advisory set was collected from NVD using heuristic matching and human triage; PyPA records should not be assumed independent of NVD or of other databases.
- NVD was excluded from primary comparisons because manually verified npm/PyPI mappings were unavailable.
- 555 source-pair rows were non-comparable; unsupported Git-only ranges, malformed ranges, and missing release universes are documented in local audit outputs.
- Fifteen registry package requests were unavailable. The main release policy excludes prereleases and yanked versions; a sensitivity analysis uses an expanded release universe.
- Manual package-match and range-interpretation validation remains outstanding. The project is therefore ongoing.

## Reproducing the analysis

Python 3.9+ and Node.js 18+ are needed. Install the dependencies:

```sh
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
npm ci
```

The current full-study runner retrieves the source snapshots and registry histories and then runs normalization, matching, analysis, and reporting:

```sh
.venv/bin/python -m src.run_study --config config.yaml
```

**Do not run the GitLab legacy retrieval step unless you have confirmed that your intended access and use are authorized under GitLab's current terms.** The source terms reviewed for this project prohibit downloading/copying/storing the content; a compliant full reproduction therefore needs written permission or a replacement source with compatible terms. The public repository intentionally omits the GitLab-derived row-level files. Raw snapshots are not committed; permitted source data must be retrieved separately. `NVD_API_KEY` may be supplied as an environment variable for API rate limits; never put credentials in a file committed to Git.

For a locally authorized snapshot, the analysis stages can be run through the runner's `--snapshot` option. Outputs are written under `data/processed/` and `results/`. The checked-in tables and figures preserve the calculated aggregate results from the completed run; the public clone does not contain all row-level inputs needed to regenerate GitLab-based aggregates.

## Repository structure

```text
config.yaml                 Study dates, ecosystems, source URLs, and paths
src/                        Collection, normalization, matching, and analysis code
tests/                      Automated tests for range semantics and set metrics
results/feasibility_report.md
results/paper_results_draft.md
results/tables/              Aggregate comparisons, models, and diagnostics
results/figures/             Generated aggregate plots
DATA_SOURCES.md              Source provenance and redistribution notes
METHODOLOGY.md               Detailed processing and analysis decisions
DATA_DICTIONARY.md           Schemas and field descriptions
CITATION.cff                 Machine-readable unpublished-project citation
```

Large source snapshots, environments, caches, and row-level files containing restricted GitLab-derived advisory content are intentionally excluded. See `.gitignore` for the publication filter.

## Citation

This is unpublished research. Please use the citation in [CITATION.cff](CITATION.cff) and do not cite it as a published paper. The project has no DOI or publication venue yet.

## License

The MIT license in [LICENSE](LICENSE) applies to original code in this project only. Third-party advisory records and datasets remain subject to their own licenses and terms; see [DATA_SOURCES.md](DATA_SOURCES.md).
