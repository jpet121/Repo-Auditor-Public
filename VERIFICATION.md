# Release verification

Return to the [review guide](GUIDE.md).
## Runtime observations and release evidence

Ordinary scans never execute project code. Runtime review marks computed imports, computed namespace reads, entry point discovery and eval or exec calls for inspection. Literal reads through globals, locals, vars, module attributes and common __all__ updates can explain imports. The runtime_sites section records locations without recording evaluated values. Shadowed built-ins, assembled names, plugin registration and unseen branches can still require manual review.

More → Trace trusted Python script runs a script you select in the existing temporary offline Linux copy. The script must be trusted. The tracer adds the project and src to the Python search path and uses the system interpreter. It reports executed files and which marked lines ran. One reached line does not prove every expression ran. Threads and subprocesses may be missed. Traces are diagnostic and never earn execution points. Project code can interfere with its own trace.

More → Check built documentation accepts a relative documentation source folder and the corresponding existing HTML output folder. The app checks targets from flagged local links against actual pages and IDs without loading external URLs, JavaScript or plugins. Export the report for individual results. The HTML fingerprint identifies what was checked. Supply output from the correct revision. Target existence alone cannot establish build provenance or that a particular link rendered. This evidence is separate from the static score.

More → Check release candidate compares a source ZIP with the selected project. It recompiles eligible Python files without executing them. The report separates distribution blockers from missing evidence. Select the reviewed copy if files were intentionally omitted. Use Run test first for matching trusted Linux test evidence. A match against an incomplete inventory is partial. A privacy warning is a reason to review, not proof of a leaked secret. Passing these checks never grants publication approval. No package is uploaded.

Example commands using the bundled Python from the application directory, with new report destinations outside the project:

    python -B app.py PROJECT --site BUILT_HTML --docs-root docs --out DOC_REPORT

    python -B app.py PROJECT --trace trusted_smoke.py --out TRACE_REPORT

    python -B app.py PROJECT --candidate SOURCE.zip --out ZIP_REPORT

    python -B app.py PROJECT --candidate SOURCE.zip --candidate-test trusted_smoke.py --out TESTED_REPORT

Only pass --trace or --candidate-test for a script you intend to execute. The optional test runs on a temporary source copy. ZIP comparison checks that the candidate matches that source. Neither option installs the ZIP. Exit 2 means a candidate is blocked or incomplete, exit 3 means tracing did not pass. Inspect the JSON report. For publication formats such as wheels and npm tarballs, validate the actual packaged artifact separately.

### Build trusted documentation offline on Linux

    python -IB benchmark/build_docs.py PROJECT docs/conf.py NEW_REPORT --dependencies TOOLS

    python -IB benchmark/build_docs.py PROJECT mkdocs.yml NEW_REPORT --dependencies TOOLS

This explicit command runs project configuration and plugins. Use only trusted source and isolated dependency directories containing the necessary Python packages for /usr/bin/python3. Repeat --dependencies in search order if needed. It requires a complete, unlinked inventory, Bubblewrap, timeout and prlimit. A disposable copy is built offline. The command retains the private build log and HTML target evidence, then discards the generated site. Inspect warnings. An error line produces a nonzero result even if the builder exits successfully. Use your own trusted build for custom preprocessing or a nonstandard docs_dir. Check the output with --site and --docs-root.

### Documentation and external build results

Broken local links and confirmed missing HTML targets appear under candidate.advisories. They still affect documentation scoring. When working links are required for delivery, answer yes to the desktop documentation prompt or use --require-docs with --candidate. This blocks the candidate on actionable broken links, including links that only resolve in companion source. Unverified generated targets require additional evidence.

## Offline build and signed receipts

On Linux choose a trusted project and click **Build offline**. Pick a new private output directory. Build scripts run in an ephemeral offline Bubblewrap copy using local tools. The window stays responsive. Review build.log, including compiler diagnostics, and receipt.json. **Verify receipt** loads the pair for the current scan. Then use More → Check release candidate. Changing projects or rescanning drops the in-memory receipt.

    python -B app.py PROJECT --build NEW_BUILD_DIR

    python -B app.py PROJECT --candidate PROJECT.zip --build-evidence NEW_BUILD_DIR/receipt.json --out NEW_REPORT

Use Python 3.14 with -B. Omit -I if the application directory is absent from sys.path. Use --require-docs for strict delivery. Existing unsigned stage files are rejected. A failed build, installation or smoke test blocks the candidate. Missing or timed-out checks stay unverified. Signed results do not grant release approval, replace matching internal test evidence or clear independent privacy holds.

Install /usr/bin/openssl, Bubblewrap, GNU timeout, prlimit, make and GCC/G++ on Linux. Install system Python and any required compilers, pip, npm or other tools under /usr. The runner does not download missing dependencies. ~/.repo-auditor-identity holds the local Ed25519 key pair outside the kit. Keep this directory private and back it up securely. Never distribute sign.pem. Only the local public key is trusted. Losing the key pair requires reprovisioning and new builds. Signatures bind the scan snapshot, command recipe hash, log digest, completion time, exit status and stage results. This authenticates a result from this installation. It cannot prove upstream provenance, toolchain integrity, honest tests or integrity of the local account. Snapshots include paths and modification times. Build again after moving or editing a project.

Only run trusted code. No downloads occur during builds. Generic profiles recognize CMake, Go modules, Python packaging manifests, package.json and Makefile, in that order. Make uses make, make install DESTDIR and make test. CMake expects install and CTest targets. Go runs build, vet, install and test. The Python fallback tests an import inferred from the distribution name. npm uses offline dependencies, packs the project and imports the installed entry point with installation hooks disabled. Unavailable dependencies or nonstandard layouts can fail in this environment. Inspect the log before attributing failure to upstream. Generic profiles run by default. Exact benchmark recipes require a separately provisioned, trusted ~/.repo-auditor-buildkit with tools, wheels and deps directories. The private kit is excluded from releases.

Ordinary scans never invoke build commands. Native review checks conventional header guards and simple literal Go embed targets. It also flags case mismatches in quoted local includes. These are review signals. Conditional compilation, generated files, multiline macros and complex embed patterns require build evidence.

## Existing private installations

Only a trusted legacy installation with the original Application and Runtime layout should set REPO_AUDITOR_PRIVATE_INSTALL=1 for its launcher.
This selects its existing Runtime/BuildIdentity and Runtime/BuildKit instead of the default home directories.
Never set it globally or copy private keys into a downloaded archive.
