# GitHub unreviewed-advisory sensitivity check

The reviewed GitHub advisory set is the primary sample. The timestamped snapshot contains 283,229 unreviewed advisory files under its 2021–2025 year folders. Parsing those records produced zero eligible npm/PyPI package-advisory rows with affected-package data. The unreviewed sample therefore cannot support a package-level affected-release comparison for this study window.

This is a data limitation, not a zero-disagreement result. The unreviewed records remain in the raw snapshot and their attempted parsing counts are recorded in `../data/processed/normalization_counts_unreviewed.json`; no unreviewed comparisons were added to the primary estimates.
