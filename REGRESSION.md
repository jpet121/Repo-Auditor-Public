# Regression tests

Return to the [review guide](GUIDE.md).
## Regression suite

Use Python 3.14 from the source directory. The test suite runs without the optional external review engine.

    python -B -m unittest discover -s tests -v

On Linux run the field benchmark into a new results directory. Use the extracted corpus folder with all 27 .tgz files for an exact offline replay.

    python -IB -Wignore benchmark/run.py /path/to/new-results --archives /path/to/corpus

Omitting --archives downloads the public GitHub archives. Any hash mismatch stops the run. The golang/example master snapshot was commit 7f05d217867b2af52b0a28c6d1c91df97e1b5b39. Use the archived inputs if upstream changes. No project code is executed. The suite verifies archive hashes, file counts and inventory gaps. It checks Python compilation, duplicate evidence, directory links, future directives and three known broken links. It also runs ten controls in each of three disposable projects. Compare findings by rule before updating expectations. Total warning count alone is not a quality measure.

## Repeat the calibration checks

    python -IB benchmark/calibrate.py /path/to/new-controls.csv

For comparison add --source pointing at a previous repo-auditor directory. The unit suite asserts all control outcomes. Controlled projects contain 10 files or destinations for the reference series and 7 or 13 in the validation series. The reference is the known clean or resolved fraction multiplied by the section budget. These cases test proportionality and boundaries, not a statistical model of release outcomes. The original point budgets remain policy choices. The field run writes a .score JSON file for each project alongside the findings. Its bundled baseline.csv is the original first benchmark.

Additional regression controls:

    python -IB benchmark/dynamic_cases.py NEW_DYNAMIC.csv

    python -IB benchmark/release_cases.py NEW_RELEASE.csv

The release suite requires the Linux runner prerequisites and exercises only its fixed temporary examples. Run the standard tests on both supported platforms. The optional documentation and artifact evidence checks do not change static benchmark scores.

## Privacy and published packages

    python -IB benchmark/privacy_cases.py NEW_CASES.csv

    python -IB benchmark/published_cases.py PINNED_ARTIFACT_FOLDER NEW_RESULTS.csv

The first command replays the mixed-content fixtures. The second expects the 39 original artifact bytes under the names in benchmark/packages.csv. It checks SHA-256 before unpacking regular files into disposable directories. It does not install packages or run their code. Use Linux for comparisons with the archived results. To compare another revision, add --source pointing to its repo-auditor directory. The output separates unmodified payloads from checks made after adding artificial control files to disposable copies. A normalized ZIP checks file content, not package installer behavior or upstream authenticity.

### Compare published documentation with source

    python -IB benchmark/published_cases.py PINNED_ARTIFACT_FOLDER RESULTS.csv --source-archives PINNED_SOURCE_FOLDER

The standalone column always evaluates the normalized package alone. With companion archives, status can also take account of a missing local target present in the pinned source tree. This requires a hash-verified source archive, byte-identical referring document and matching target path. Missing anchors and masked destinations still require review. Source-only links require manual verification of the rendered documentation and cannot earn a pass. The source snapshot may differ from the exact build revision. The 12 additional packages lack companion archives. The normal application candidate check remains standalone.

Run benchmark/privacy_cases.py against both versions with --source to compare controls. Module attribution, repeated structured author credits, certificate inventory headers and recognized program expressions remain visible as context. Unverified contacts, examples containing opaque credentials and fixture key material still warrant inspection.
