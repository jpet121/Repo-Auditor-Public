# Repo Auditor Public v1.1.0 test results

| Check | Result |
| --- | --- |
| Linux x64, bundled Python 3.14.11 | 82 passed |
| Windows 11 x64, bundled Python 3.14.11 | 75 passed, 7 skipped |
| Windows 11 x64, independent Python environment | 75 passed, 7 skipped |
| Linux control cases | 188 passed |

The Windows runs skipped five Linux-only checks and two symlink tests that require additional privileges. Both launchers scanned a sample folder without Python on PATH. Both loaded Tcl/Tk from the extracted archive. These checks used existing hosts.

The Linux desktop workflow exercised scanning, filtering, rechecking, an offline Make build, installation and smoke testing. It verified report export and rejection of an altered build log. Other build profiles depend on locally available tools.

## Earlier cleanup and field results

These baseline measurements predate the public packaging changes. The cleanup tool blocked automatic approval after a protected test setup changed. Both versions passed with either test setup.

![The cleanup cleared 43 Python findings and 11 documentation findings. Maximum nesting fell from 17 to 3.](cleanup.png)

The test now registers temporary directory cleanup with unittest. Its assertions stayed the same. Both versions passed all 79 Linux tests using each test suite.

## Archived benchmark replay

During cleanup, 27 pinned repositories produced identical findings and scores before and after the changes. All 30 injected controls passed. Reports for 39 published packages matched byte for byte. These comparisons check consistency. They do not establish detection accuracy or confirm that every package installs.

All 103 generated build recipes matched previously recorded command digests. This comparison did not rerun the 103 upstream builds.

[Back to Repo Auditor](README.md)
