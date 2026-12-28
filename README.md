# Repo Auditor Public

Ask **Codex, Gemini CLI or Claude Code** to check a project before you share it. Repo Auditor scans the folder for possible secrets, broken links and duplicate files. Your assistant can summarize the findings and show you the private report.

## Quick start with your AI assistant

> Run Repo Auditor Public against "X"

1. [Download the 13-file ZIP](https://github.com/jpet121/Repo-Auditor-Public/releases/latest/download/Repo-Auditor-Public.zip) and extract it. If you already have Repo Auditor Public, use your existing copy.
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

## Review a project privately

Pause edits. Choose a trusted folder. Check Private checkout to block desktop releases and runner exports.

## Review findings

Separate exclusion patterns with commas. Filter findings and check Issue for missing link targets.
Select findings, choose Decide and record a reason. Save review before Recheck, which clears decisions.
Use Resume review with review.json to recover decisions for an unchanged project. Renew decisions after edits.

Save reviews and export reports to new private folders outside the project. Open report.html.
Check filenames and Git details before sharing. Keep private reviews out of shared portfolios.
Treat scores out of 75 as advice. Handle publication separately.

## Create a reviewed copy

Back up Git history and staging separately. Copies exclude the root .git directory.
Scan without exclusions. Check gaps and dynamic dependencies. Protect notices, tests, routes and required data.

- Start with Conservative, the desktop default, for temporary files.
- Choose Standard, the command-line default, to include historical files.
- Choose Aggressive or Custom to include duplicates.
- Choose Distribution to omit private files and build release.zip.

Use only blank KEY= lines in .env.example, even without .env. Match the key order in .env.
Resolve conflicts before retrying. Keep protected and referenced files.
Rejecting or deferring any finding blocks omission of that file.

Select findings again to omit their files, even if you already approved them. Clear the selection to keep everything.
Check the list carefully. Selection can omit eligible files without a prior approval decision.
Choose Create reviewed copy and confirm the omissions.

## Verify and recover

Keep the whole output private and intact, including project, private-backup, recovery.json and any release.zip.
Use More > Verify reviewed copy to check integrity. Inspect a separate copy and review binaries manually.
To check release.zip, scan the output's project folder first. Choose More > Compare ZIP.
Check file contents, permissions and empty folders. Test the package before sharing.

Resume interrupted desktop copies via More > Resume approved copy. Open plan.json in the sibling .review folder.
For Distribution, first select the approved public source. After source changes or the 30-day expiry, review again with a new destination.

Choose Restore and select the whole output folder. Restore into a fresh folder.
Review backups after 30 days. Delete manually. Keep one verified backup. Use the edition that created older records.

## Run commands

Use Python 3.14 with Tkinter and Git from the repository root. Substitute paths and check omissions first.
Choose new destinations outside the source and recovery folders.

```sh
python3 -B app.py "PROJECT" --out "NEW_REPORTS"

python3 -B app.py "PROJECT" --review --omit archive/old.txt --out "NEW_COPY"

python3 -B app.py "NEW_COPY" --restore --out "NEW_RECOVERY"

```

Restore all inventoried files by default. Add --omit to restore only named omissions.
If other omissions remain, expect Distribution restores to reapply privacy checks and rebuild release.zip.
If privacy checks block a file, restore without --omit into a new private folder.

## Check a runner result

Use a complete public scan. Choose More > Export runner request. Select a trusted Python script that takes no arguments.
Transfer runner.json privately. Match the project files, permissions and folders on the runner.
For a local check, choose Run test. Use these Linux requirements for both methods.
Run offline as a non-root Linux user with Bubblewrap, user namespaces and /usr/bin/python3.
Replace REQUEST and TEST with the request and test values from runner.json. Write the result outside PROJECT.

```sh
python3 -B app.py "PROJECT" --runner "REQUEST" --test "TEST" > "result.json"
```

Choose More > Check runner evidence. Select the same script and result.json.
Verify the sender separately. Regenerate old requests. Separate external evidence from local results.

Investigate failures despite hidden output. File changes can fail a test even after a successful exit.
Check prerequisites and the 45-second timeout for blocked runs.
Use More for public GitHub downloads and blank templates.

## For contributors

Use the full [source repository](https://github.com/jpet121/Repo-Auditor-Public) for tests and the optional BUILD adapter. The 13-file download excludes both.


```sh
python3 -B -m unittest discover -s tests -v
```

Two filesystem watcher tests run only on Linux. The optional build review adapter is separate from this suite.
To use it, set `REPO_AUDITOR_BUILD` to a trusted external Build Quality and Cleanup directory containing `audit.py`.
Run `python3 -B -m tools.build_review ../build-review` with a new destination. Install any engine dependencies separately.
Use a Git checkout for this optional review. An unverified result requires separate engine review and evidence.

## License

Anyone can use, modify and share this tool under the [MIT License](LICENSE).
Python, Tk, Git, Bubblewrap and the optional Build Quality and Cleanup engine are separate installations with their own terms.
