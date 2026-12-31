# Repo Auditor Public

**v1.1.0** · [Test results](RESULTS.md) · [Release notes and checksums](https://github.com/jpet121/Repo-Auditor-Public/releases/tag/v1.1.0)

Check a local project for possible secrets, broken links and duplicate files before sharing it. Review findings, record decisions and verify a separate copy while keeping the original project intact.

## Open the desktop app

Choose the matching x64 archive from [GitHub Releases](https://github.com/jpet121/Repo-Auditor-Public/releases). Extract the complete folder outside your projects. The desktop archives include Python and Tk. No separate Python or Visual C++ runtime installer is needed. Git is required for Git checkouts.

| System | Launch this edition |
| --- | --- |
| [Download for Windows 11 x64](https://github.com/jpet121/Repo-Auditor-Public/releases/download/v1.1.0/Repo-Auditor-Windows-x64.zip) | Double-click **Start Windows.cmd**. The app includes its Python, Tcl/Tk and supporting DLLs. |
| [Download for Linux x64 with glibc 2.17 or newer](https://github.com/jpet121/Repo-Auditor-Public/releases/download/v1.1.0/Repo-Auditor-Linux-x64.tar.gz) | Run `sh "Start Linux"` from the extracted folder on an X11 or XWayland desktop. |

Compare the archive with [SHA256SUMS](https://github.com/jpet121/Repo-Auditor-Public/releases/download/v1.1.0/SHA256SUMS) before extracting. Earlier releases use different launchers. Keep the extracted files together.

## Try a scan

1. Create a scratch folder containing a README.md with the text `[Guide](missing.md)`.
2. Select **Choose folder** and open that folder. Find the broken link in the results.
3. Create missing.md there and choose **Recheck**. The warning should disappear.

Use **Save review** before rechecking a real project. Recheck clears decisions. Export private reports to a fresh folder outside the project.

## What's included

Ordinary scans do not execute project code. Review potential secrets, binary files, coverage gaps and Git history before sharing. A high score does not authorize release.

The Linux runner uses Bubblewrap and local tools for trusted execution, tracing and offline builds. It needs system dependencies. The private tool cache, signing identity and external review engine are excluded. A new local identity is created for signed builds.

[Review and recovery](GUIDE.md) · [Build requirements](VERIFICATION.md) · [Regression tests](REGRESSION.md) · [Results](RESULTS.md)

## Run from source

GitHub's automatic source archives require Python 3.14 with Tkinter and Git. From the directory containing app.py, run these commands with python3.14 on Linux or py -3.14 on Windows.

```sh
python3.14 -B app.py
python3.14 -B app.py "PROJECT" --out "NEW_PRIVATE_REPORT"
python3.14 -B -m unittest discover -s tests -v
```

The optional review adapter reads REPO_AUDITOR_BUILD. Set it only to a trusted external installation containing audit.py. Run `python3.14 -B -m tools.build_review NEW_OUTPUT` to review a source checkout.

## License

Repo Auditor uses the [MIT License](LICENSE). See [third-party notices](NOTICE.md) for the desktop dependencies.

### Local source launchers

Use `./Start Linux` or `Start Windows.cmd` from a checkout. The launchers look
under `~/.local/share/repo-auditor/Runtime` for the matching bundled interpreter
before using system Python 3.14 with Tk. On Windows, `~` means your user profile.
Keep the runtime outside Git. A migrated BuildIdentity and BuildKit there work
together on Linux. An existing home-directory signing identity takes precedence.
For the optional adapter, point REPO_AUDITOR_BUILD at your trusted engine folder.
