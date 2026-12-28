# Repo Auditor Public

Ask **Codex, Gemini CLI or Claude Code** to check a project before you share it. Repo Auditor scans the folder for possible secrets, broken links and duplicate files. Your assistant can summarize the findings and show you the private report.

## Quick start with your AI assistant

> Run Repo Auditor Public against "X"

1. Choose **Code → Download ZIP** on GitHub and extract it. If you already have Repo Auditor Public, use your existing copy.
2. Point your assistant to the **tool folder** containing `app.py` or directly to its [AGENTS.md](AGENTS.md) instructions. Use a session that can access local files and run commands. The tool needs Python 3.14 with Tkinter and Git.
3. Give your assistant access to the **project or build folder** you want checked. Replace `X` in the prompt with that folder’s path. If you have a single file in mind, use its containing folder. The scan covers the whole folder.

   **Windows example**

   > Run Repo Auditor Public against "C:\Projects\My Project"

   **Linux example**

   > Run Repo Auditor Public against "/projects/My Project"

The audit leaves your project unchanged. Ask your assistant to show you any gaps in coverage and the location of `report.html`. Review the findings before creating a separate copy to share.

## Other ways to run Repo Auditor

On Windows, replace `python3` with `py -3.14`.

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
