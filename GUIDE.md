# Review a project privately

See [installation and launch instructions](README.md).
Pause edits. Choose a trusted folder. Check Private checkout to block desktop releases and runner exports.

For build receipts, HTML checks and release decisions, see [Release verification](VERIFICATION.md).
For archived inputs and expected results, see [Regression tests](REGRESSION.md).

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
Review backups after 30 days. Delete manually. Keep one verified backup. Use the original edition for older records.

## Run commands

Use Python 3.14 with Tkinter and Git in the source directory. Substitute paths and check omissions first.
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

## Reading the priority column

Review items come first, including potential credentials even in documentation and examples. A match is a prompt to investigate, not proof of a live secret. Normal findings follow. Context items include duplicates and lower-priority matches in fixtures, tests, examples and generated files. Filter by priority or context using the search field. Path and header heuristics can misclassify files. Verify intent before acting.

The JSON report groups identical files by SHA-256 in duplicate_groups, including empty files. Empty copies do not create standalone duplicate warnings. The short group ID in the table is for navigation. Never assume a duplicate is safe to remove.

## Static review and score interpretation

Read the static score out of 40 separately from test evidence out of 35. The exported health object includes the component values, coverage counts, execution status and privacy vetoes. No score grants publication approval.

- Cleanliness awards up to 15 points proportional to inventoried entries without actionable temporary or historical warnings. Gaps count as unchecked entries, including one per skipped directory. A source syntax error or conflict blocks all 15. Empty inventories earn zero.
- Privacy awards 15 only with no privacy veto, binary review or inventory gap. This is a gate, not proof that files are safe to publish.
- Markdown awards 10 times the fraction of distinct checked local targets resolved. Unverified generated targets and possible translation fallbacks receive no credit and are listed separately. A normal Markdown page without local links earns 10. No eligible Markdown earns zero. Context-only pages do not count.
- A passing test tied to this snapshot earns 25. A matching file hash earns another 10 with that pass. A stale or absent test earns zero. A matching hash alone cannot prove the breadth of testing.

Import checks use the bundled Python compiler's symbol tables. Imports in package initializers can be re-exports and are kept in context. Dynamic namespace edits, runtime imports, branch-dependent assignments and string-based registries still require review.

Documentation checks use static source evidence, including MkDocs routes, explicit generator declarations, translated counterparts, API directives and Sphinx labels. No build scripts or plugins run. An unverified target requires checking the built site. Missing source links are still reported. Different site plugins may produce different anchors.


## Privacy review

Use More → Privacy summary, then filter the table by category or reason. The JSON health section includes privacy_summary. The labels describe evidence in this snapshot. They cannot establish consent, ownership or whether a credential works.

- Public metadata covers structured package authors, copyright credits, project reporting contacts and recognizable public certificate or public key containers. Pattern context covers syntax such as package versions, route references, reserved example domains and Python variable reads. Both remain visible at context priority. Matched values are not copied into the explanations.
- Personal data, Credential risk, Private file, Privacy review and Account assumption hold the privacy score and distribution check. Unclear contributor aliases, local paths and private network examples still need inspection. An example, test or license filename does not excuse an embedded secret.
- Scanning considers later matches and groups repeated findings by file and reason. A public credit can coexist with a privacy hold. One finding represents the first location of a reason in that file, not every occurrence.
- Public metadata does not grant release rights. Candidate reports ask for attribution and rights review. A private checkout is still blocked. Do not publish reports, assume a repository is safe because it is online, or remove required notices.
- An absence of holds is not a complete data inventory. Obfuscated values, uncommon encodings, images and nested archives need separate review. Public-key classification is based on container text, not cryptographic validation.

### Reuse reviewed false positives in static reports

Run a normal scan first. After inspecting an individual credential or personal
data match, record its finding ID in a private JSON object outside the project.
Each ID maps to an object with the file's full `sha256` from report.json and
a short, non-sensitive `reason`. Use only your own trusted review file.

    python -B app.py PROJECT --out NEW_REPORT --reviewed REVIEWS.json

Matching entries appear as pattern context. The JSON retains the original
category, reason code and review explanation. Changed files require fresh review.
This option does not apply to release checks or copying. Ordinary scans load
no exceptions.
