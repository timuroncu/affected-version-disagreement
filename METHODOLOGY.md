# Methodology

## Study design

This is a cross-source measurement study of affected-version claims in npm and PyPI advisories with disclosure/publication dates from 2021-01-01 through 2025-12-31. The current results are automated and exploratory; manual validation is still pending. The exact study snapshot and source hashes are recorded in local manifests, not in the public repository because raw inputs are excluded.

## Source selection and provenance

The primary source representations are reviewed GitHub advisories, PyPA OSV records, and GitLab's historical legacy database. The GitLab repository is a subset and is not the full GLAD database. Source labels and record-level provenance were retained during the local run. Shared upstream IDs or references indicate dependent representations, not independent confirmations. PyPA notes that much of its dataset was collected from NVD using heuristics and human triage. NVD was collected separately but excluded from primary comparisons because no CPE-to-npm/PyPI package mapping was manually verified.

GitLab's current database terms restrict downloading, copying, and storing its content. Therefore row-level source data, derivative comparison rows, and the local validation sample containing its advisory claims are not distributed. A full independent reproduction requires written permission or an authorized alternate source.

## Eligibility, normalization, and matching

Records were limited to the study window and target ecosystems. The primary GitHub set uses reviewed advisories; an unreviewed-record pass was conducted as a sensitivity check. Package names are normalized within ecosystem: npm package identifiers are lowercased, while PyPI names follow PEP 503 normalization. Aliases are used to associate advisory records with the same vulnerability, but matching also requires a common ecosystem and normalized package. Latest available record per source/key is used in pairwise comparison. Withdrawn, unsupported ecosystem, out-of-window, duplicate, malformed, or otherwise unusable records are recorded in local exclusion/audit files.

## Range interpretation

- npm: `node-semver` evaluates version comparisons and range expressions.
- PyPI: Python `packaging` evaluates versions under PEP 440.
- OSV ecosystem ranges are interpreted from introduced/fixed/last-affected events; explicit version lists are retained.
- GitLab ranges are parsed according to the package ecosystem, including alternative clauses.
- Git-only OSV ranges without comparable version bounds and malformed ranges are not guessed; they are marked unsupported or non-comparable.

For every matched source record, the range is evaluated over package releases obtained from the package registry. The primary analysis uses stable, non-yanked releases. A sensitivity run includes prereleases and yanked releases when metadata permits. Missing source records are not treated as empty affected sets. A comparison also requires an available registry release universe.

## Outcomes

For release sets \(A\) and \(B\):

- Exact agreement: `A == B`.
- Disagreement: `A != B`.
- Jaccard distance: `1 - |A ∩ B| / |A ∪ B|`.
- Symmetric difference: `|A △ B|`, the number of releases claimed differently.

The implementation handles empty-set cases explicitly. The primary summary reports exact agreement/disagreement proportions and Wilson 95% confidence intervals, cluster-bootstrap intervals resampling vulnerability-package keys, mean/median/spread of Jaccard distance, and mean/median symmetric difference. Breakdown tables report source pair, ecosystem, disclosure year, and provenance.

## Models

A logistic regression models pair-level disagreement with source-pair indicators, provenance, centered disclosure year, range complexity, log affected-release-union size, and mean numeric CVSS score. Standard errors are clustered by canonical vulnerability-package key. A secondary fractional-logit model uses the Jaccard outcome. Holm adjustment is applied to coefficient tests. Model diagnostics record convergence, separation checks, design conditioning, collinearity, residuals, and leverage. Comparisons lacking model covariates are excluded from the fitted sample. These models describe conditional associations; they do not support causal claims. Ecosystem is not entered separately because source-pair category determines ecosystem in the study design.

## Current results and validation status

The current primary output has 10,552 comparable source-pair rows and 3,824 disagreements (36.2%). The 95% Wilson interval is 35.3%–37.2%; the vulnerability-package cluster-bootstrap interval is 35.0%–37.4%. The model sample has 10,298 comparisons and 3,759 disagreement events. Full aggregate outputs are in `results/tables/`; the interpretation and caveats are in `results/feasibility_report.md` and `results/paper_results_draft.md`.

The local 40-case validation sample has blank reviewer decisions and notes. No manual package-match or range-interpretation validation has been completed. The row-level sample is not redistributed because it contains advisory source claims subject to source terms.
