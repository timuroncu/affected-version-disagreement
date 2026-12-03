# Data sources and provenance

This file records source identity, collection role, provenance handling, and publication limits for the current study snapshot. Collection timestamps, source revisions, and file hashes are maintained in the local retrieval manifests. Raw source checkouts and API pages are not included in this repository.

| Source | Role in study | Provenance and terms |
|---|---|---|
| [GitHub Advisory Database](https://github.com/github/advisory-database) | Reviewed npm/PyPI advisories in the primary comparisons; unreviewed records assessed separately. | The source repository states that its database is licensed CC BY 4.0. Preserve attribution and review the current license and record-level third-party rights before reuse. |
| [PyPA Advisory Database](https://github.com/pypa/advisory-database) | OSV-format PyPI records. | The repository documents that much of its data is collected from the NVD CVE feed using heuristic matching and human triage. Do not treat it as independent of NVD without provenance evidence. See its [license](https://github.com/pypa/advisory-database/blob/main/LICENSE) and [README](https://github.com/pypa/advisory-database). |
| [GitLab Gemnasium advisory database](https://gitlab.com/gitlab-org/security-products/gemnasium-db) | Historical legacy advisory representation used in the completed analysis. It is not the complete GLAD corpus. | Its [Advisory Database Terms](https://gitlab.com/gitlab-org/security-products/gemnasium-db/-/raw/master/LICENSE.md) state that GitLab grants access/view/use only for permitted uses and expressly denies rights to download, copy, or otherwise store the content. They also prohibit use of automated engines/tools to access/search/download the content. Accordingly, no GitLab raw records, row-level derivatives, or the 40-case sample containing those records are redistributed here. Full reproduction of GitLab comparisons requires written authorization or an authorized alternative dataset. |
| [NVD CVE API 2.0](https://nvd.nist.gov/developers/vulnerabilities) | Auxiliary inventory, not a primary package-level comparison source. | 170,006 records were retrieved for the study window, including 136,426 with CPE matches. There were zero manually verified npm/PyPI package mappings; no fuzzy mapping was used. Thus all NVD CVEs were excluded from primary package comparisons. The API snapshot is not redistributed. |
| [npm Registry](https://registry.npmjs.org) and [PyPI JSON API](https://pypi.org/pypi) | Release versions and dates used to expand advisory ranges into release sets. | Per-package release histories are not redistributed. Their package-specific metadata and applicable service terms remain with the registries. |

## Snapshot facts

- Study window: disclosure/publication dates 2021-01-01 through 2025-12-31.
- Retrieval began 2026-12-03T02:33:09Z (2026-12-02 in America/Indiana/Indianapolis); NVD collection completed 2026-12-03T03:05:21Z.
- The run fetched the GitHub, PyPA, and GitLab legacy repositories and NVD API records. Full source revision hashes and response checksums remain in the local raw snapshot manifests.
- Registry collection requested 2,634 packages; 2,619 were retrieved and 15 were unavailable.
- The completed aggregate analysis is retained under `results/`. The repository excludes raw snapshots and record-level processed files. The manual validation sample remains local because its rows contain record-level advisory claims, including GitLab-derived material.

## Code license versus data rights

The repository's MIT license covers original project code only. It does not sublicense or relicense GitHub, PyPA, GitLab, NVD, npm, or PyPI content. Attribution and provenance fields must be retained where redistribution is allowed. Check source terms at the time of any future collection or reuse. No credentials are required to read the checked-in aggregate results; any NVD key should be provided through the process environment and never committed.
