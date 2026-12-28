# Repo Auditor Public

Run a local repository audit before sharing a project. Find possible secrets, broken links and duplicate files, then create a reviewed copy.

**Who it helps**

Anyone who wants a second look at a project folder before sharing it. You can use the desktop app, a terminal or an assistant with local file access.

## Why it matters

A project folder can contain private settings, old files and links that only work on your computer.

Repo Auditor shows what to check and lets you save a separate copy while keeping your original files intact.

## Quick start

Choose **Code → Download ZIP** on GitHub. Extract the ZIP. Use Python 3.14 with Tkinter and Git. On Windows, replace `python3` with `py -3.14`.

1. Open the extracted folder containing `app.py` in an assistant that can read local files and run commands. Give it access to the project folder too.
2. Replace X with the path to the folder you want checked.

   > Run Repo Auditor Public against "X"

   **Windows example**

   > Run Repo Auditor Public against "C:\Projects\My Project"

   **Linux example**

   > Run Repo Auditor Public against "/projects/My Project"

3. If your assistant needs instructions, point it to [AGENTS.md](AGENTS.md). Ask it to summarize the findings and show you the private report.

## Run it yourself

From the extracted Repo Auditor folder, open the desktop app with `python3 -B app.py`. Choose a folder, then **Export reports**.

For a terminal scan, replace both example paths. Choose a new report folder outside the project.

```sh
python3 -B app.py "/path/to/My Project" --out "../private-report"
```

**Expected result**

Open `report.html` in the new report folder. Check the flagged files and any gaps in coverage. The same folder contains JSON, CSV and Markdown reports.

## Limits

Use trusted projects. A scan can miss problems. Review binaries and Git history separately. Keep reports, backups and recovery records private. Repo Auditor does not publish your files.

Keep project, private-backup, recovery.json and any release.zip together in a private folder.
Public GitHub downloads and external runners are optional network operations.

Offline project tests require non-root Linux, Bubblewrap, user namespaces and /usr/bin/python3.
On Windows, use the review, report, copy and restore features. Run offline tests on Linux.

## Verify the installation

```sh
python3 -B -m unittest discover -s tests -v
```

Two filesystem watcher tests run only on Linux. The optional build review adapter is separate from this suite.
To use it, set `REPO_AUDITOR_BUILD` to a trusted external Build Quality and Cleanup directory containing `audit.py`.
Run `python3 -B build_review.py ../build-review` with a new destination. Install any engine dependencies separately.
Use a Git checkout for this optional review. An unverified result requires separate engine review and evidence.

## Help

See the [guide](GUIDE.md) for copy policies, recovery and test evidence. Anyone can use, modify and share the tool under the [MIT License](LICENSE).
