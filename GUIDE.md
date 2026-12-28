# Review a project privately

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
python -B app.py "PROJECT" --out "NEW_REPORTS"

python -B app.py "PROJECT" --review --omit archive/old.txt --out "NEW_COPY"

python -B app.py "NEW_COPY" --restore --out "NEW_RECOVERY"

python -B -m unittest discover -s tests -v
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
python -B app.py "PROJECT" --runner "REQUEST" --test "TEST" > "result.json"
```

Choose More > Check runner evidence. Select the same script and result.json.
Verify the sender separately. Regenerate old requests. Separate external evidence from local results.

Investigate failures despite hidden output. File changes can fail a test even after a successful exit.
Check prerequisites and the 45-second timeout for blocked runs.
Use More for public GitHub downloads and blank templates.
