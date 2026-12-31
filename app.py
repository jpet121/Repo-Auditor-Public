from repo_auditor.evidence_checks import BuiltSite, candidate
"""Scan a trusted project and save private reports outside it."""
import argparse,json,os,tempfile,uuid
from pathlib import Path
from repo_auditor import delivery as core
from repo_auditor import transactions as tx
from repo_auditor import workflow
from repo_auditor.integrity import exercise
from repo_auditor.portfolio import templates,portfolio
from repo_auditor.public_read import repositories,download

def summary(data):
    score = core.health(data)
    privacy = score['privacy_summary']
    held = sum(privacy[k] for k in score['vetoes'])
    return (f"Static {score['static_score']}/40 · Tests {score['execution_status']} · "
            f"{len(data['files'])} files · {len(data['findings'])} findings · {len(data['gaps'])} gaps · "
            f"{held} privacy holds · {privacy['Public metadata']} public metadata")

import tkinter as tk
from tkinter import ttk,filedialog as files,messagebox as msg,simpledialog as ask
from functools import partial

def choose(title,dialog=None):
    path=(dialog or files.askdirectory)(title=title)
    if not path:raise InterruptedError
    return Path(path)

open_file=partial(choose,dialog=files.askopenfilename)

def desktop():
    win=tk.Tk()
    win.title('Repo Auditor · Independent review')
    win.geometry('1010x630')
    top=ttk.Frame(win,padding=8)
    top.pack(fill='x')
    ttk.Label(top,text='Exclude patterns, separated by commas').pack(side='left')
    filters=ttk.Entry(top)
    filters.pack(side='left',expand=True,fill='x')
    private=tk.BooleanVar()
    ttk.Checkbutton(top,text='Private checkout',variable=private).pack(side='left')
    bar=ttk.Frame(win)
    bar.pack(fill='x')
    status=tk.StringVar(value='Pause edits. Choose a trusted folder.')
    ttk.Label(win,textvariable=status,padding=8).pack(fill='x')
    table=ttk.Treeview(win,columns=('path','issue','priority','line','decision'),show='headings')
    def sort(k):
        for i,item in enumerate(sorted(table.get_children(),key=lambda t:table.set(t,k))):
            table.move(item,'',i)
    for k,width in zip(table['columns'],(365,285,95,55,105)):
        table.heading(k,text=k.title(),command=partial(sort,k))
        table.column(k,width=width)
    table.pack(fill='both',expand=True,padx=10)
    bottom=ttk.Frame(win,padding=8)
    bottom.pack(fill='x')
    ttk.Label(bottom,text='Filter').pack(side='left')
    search=tk.StringVar()
    ttk.Entry(bottom,textvariable=search).pack(side='left')
    policy=ttk.Combobox(bottom,state='readonly',values=tuple(core.POLICIES))
    policy.current(0)
    policy.pack(side='left')
    controls(bar,bottom,table,filters,private,status,search,policy)
    win.mainloop()

def controls(bar,bottom,table,filters,private,status,search,policy):
    state=[]
    def current():
        core.need(state,'Choose a project first')
        return state
    def dest():
        path=choose('New private folder outside the project',files.asksaveasfilename)
        if state:tx.outside(state[0],path)
        return path
    def draw(*event):
        if not state or event and event[-1]!='write':return
        root,d=state
        table.delete(*table.get_children())
        query=search.get().lower()
        for f in d['findings']:
            row=[core.mask(f['path']),core.issue_label(f),f.get('priority','normal'),f['line'],f['approval']]
            if query in str(row).lower():table.insert('','end',iid=f['id'],values=row)
        status.set(root.name+' · '+summary(d))
    def load(mode):
        if mode=='resume':
            state[:]=tx.resume(open_file('Open review.json'))
            filters.delete(0,tk.END)
            filters.insert(0,', '.join(state[1]['exclusions']))
        else:
            root=current()[0] if mode=='again' else choose('Choose a trusted project')
            d=core.scan(root,list(filter(None,map(str.strip,filters.get().split(',')))))
            state[:]=root,d
        private.set(private.get() or state[1].get('private',False))
        draw()
    def privacy(*event):
        if state and event:
            state[1]['private']=private.get()
    private.trace_add('write',privacy)
    search.trace_add('write',draw)
    actions(bar,bottom,table,current,dest,draw,load,policy,status)

def actions(bar,bottom,table,current,dest,draw,load,policy,status):
    def button(parent,label,fn):
        widget=ttk.Button(parent,text=label,command=fn)
        widget.pack(side='left',padx=2)
        return widget
    def error(kind,value,tb):
        if tb and kind!=InterruptedError:msg.showerror(kind.__name__,str(value))
    bar.winfo_toplevel().report_callback_exception=error
    button(bar,'Choose folder',partial(load,'open'))
    button(bar,'Recheck',partial(load,'again'))
    button(bar,'Export reports',lambda:core.export(current()[1],dest()))
    button(bar,'Save review',lambda:tx.checkpoint(*current(),dest()))
    button(bar,'Resume review',partial(load,'resume'))
    def decide():
        d=current()[1]
        ids=table.selection()
        core.need(ids,'Select findings first')
        action=ask.askstring('Decision','Enter approve, reject or defer')
        reason=ask.askstring('Reason','Explain your choice')
        if action and reason:tx.decisions(d,ids,action,reason);draw()
    def create():
        root,d=current()
        omit=sorted({f['path'] for f in d['findings'] if f['id'] in table.selection()})
        core.need(set(omit)<=set(core.eligible(d,policy.get())),'Select eligible files or clear selection to keep all.')
        target=dest()
        if msg.askyesno('Review copy',f"Keep the entire output private and unchanged for recovery. Copy to {target}?\nOmit {len(omit)} files\n"+'\n'.join(omit)):
            workflow.continue_operation(workflow.prepare(root,d,policy.get(),omit,target,30,False))
            status.set(f'Keep {target} intact. Inspect a separate copy of project.')
    button(bottom,'Decide',decide)
    button(bottom,'Create reviewed copy',create)
    def restore():
        op=choose('Select intact output with project, private-backup, recovery.json and any release.zip')
        core.restore(None,op,dest())
    button(bottom,'Restore',restore)
    more(bar,bottom,current,dest,status,button)

def more(bar, bottom, current, dest, status, button):
    def test():
        root, d = current()
        core.need(
            not d["exclusions"] and not d["gaps"],
            "Rescan without exclusions and resolve inventory gaps before testing",
        )
        entry = open_file("Trusted Python test").relative_to(root).as_posix()
        if msg.askyesno("Run offline", f"Run {entry} in a temporary Linux copy?"):
            d["test"] = exercise(root, entry, d["snapshot"])
            status.set(d["test"]["status"])

    menu = tk.Menu(bar, tearoff=False)

    def add(label, fn):
        menu.add_command(label=label, command=fn)

    _copy_actions(add, current, dest, status)
    _evidence_actions(add, current, dest)
    _inspection_actions(add, current, status)
    _build_controls(bar, button, current, dest, status)
    button(bottom, "Run test", test)

    def privacy_summary():
        score = core.health(current()[1])
        counts = score["privacy_summary"]
        lines = [f"{label}  {count}" for label, count in counts.items() if count]
        lines.extend(
            [
                "",
                "Filter the main list by a label to inspect the reasons.",
                "Public metadata is still redacted. Confirm rights before sharing.",
            ]
        )
        msg.showinfo("Privacy review", "\n".join(lines))

    add("Privacy summary", privacy_summary)
    add("Verify reviewed copy", lambda: msg.showinfo("Integrity", workflow.regression(choose("Reviewed copy"))))
    ttk.Menubutton(bar, text="More", menu=menu).pack(side="left")


def _copy_actions(add, current, dest, status):
    add("Download public projects", partial(batch, dest, status))
    add("Resume download", partial(batch, dest, status, True))

    def resume_copy():
        file = open_file("Open plan.json")
        plan = tx.load(file)["plan"]
        if plan["policy"] == "Distribution":
            root, d = current()
            core.need(root == Path(plan["source"]) and not d.get("private"), "Select the public source first")
        workflow.continue_operation(file)

    add("Resume approved copy", resume_copy)
    add("Create blank templates", lambda: templates(*current(), dest()))
    add("Portfolio", lambda: portfolio(*current(), dest(), {current()[0].name: current()}))


def _evidence_actions(add,current,dest):
    def runner(export):
        root,d=current()
        workflow.signature(d)
        entry=open_file('Expected Python test').relative_to(root).as_posix()
        if export:workflow.runner_request(root,d,dest(),entry)
        else:msg.showinfo('Provided evidence',workflow.evidence(d,open_file('Runner result JSON'),entry=entry,root=root))
    add('Export runner request',partial(runner,True))
    add('Check runner evidence',partial(runner,False))
    def compare():
        report=current()[1]
        changes=core.compare(open_file('ZIP'),core.manifest(report),report['folders'])
        msg.showinfo('Differences',changes or 'None')
    add('Compare ZIP',compare)
    def inspect_site():
        root, report = current()
        prefix = ask.askstring('Source folder','Relative documentation folder, for example docs or .')
        if prefix is None:
            return
        site = BuiltSite(choose('Choose generated HTML output'))
        core.need(core.inventory(root,report['exclusions'])[0]==report['snapshot'],'Rescan the changed project')
        result = site.report(report, prefix)
        report['built_site'] = result
        count = sum(row['status']=='present' for row in result['checks'])
        msg.showinfo('Built documentation',f"{count} of {len(result['checks'])} flagged targets found in {result['html_pages']} pages. Export for details.")
    add('Check built documentation',inspect_site)


def _inspection_actions(add, current, status):
    def inspect_release():
        root, report = current()
        archive = open_file("ZIP matching this project")
        has_defects = any(
            f["category"] == "Broken link" and f["priority"] != "context" for f in report["findings"]
        )
        rendered = report.get("built_site", {}).get("checks", [])
        strict = (
            has_defects or any(c["status"] in {"missing page", "missing anchor"} for c in rendered)
        ) and msg.askyesno("Documentation policy", "Must all local documentation links work for this release?")
        result = candidate(root, report, archive, docs_required=strict)
        report["candidate"] = result
        msg.showinfo(
            "Source ZIP",
            "\n".join(
                [
                    result["status"],
                    *result["blockers"],
                    *result["missing_evidence"],
                    *["Advisory — " + a for a in result["advisories"]],
                    result["scope"],
                ]
            ),
        )

    def trace_script():
        root, d = current()
        core.need(not d["exclusions"] and not d["gaps"], "Use a complete inventory")
        entry = open_file("Trusted Python script for offline tracing").relative_to(root).as_posix()
        if msg.askyesno("Trace trusted script", f"Run {entry} offline in a disposable Linux copy?"):
            d["trace"] = exercise(root, entry, d["snapshot"], trace=True)
            status.set("Trace " + d["trace"]["status"] + ". Export reports for observed paths.")

    add("Trace trusted Python script", trace_script)
    add("Check release candidate", inspect_release)


def _build_controls(bar, button, current, dest, status):
    def build_project():
        from repo_auditor.offline_build import run

        root, d = current()
        if not msg.askyesno(
            "Build offline",
            "Run trusted build and test scripts in an isolated Linux copy? No network or publication.",
        ):
            return
        folder = dest()
        _start_build(bar, build_button, current, d, status, run, root, folder)

    def check_build():
        from repo_auditor.build_signing import verify

        root, d = current()
        path = open_file("Select receipt.json")
        receipt = tx.load(path)
        from repo_auditor.inspect_project import inventory

        core.need(inventory(root, d["exclusions"])[0] == d["snapshot"], "Recheck the changed project first")
        verify(receipt, d["snapshot"], path.with_name("build.log").read_bytes())
        d["build_receipt"] = receipt
        d.pop("candidate", None)
        status.set("Verified receipt and build log · " + receipt["profile"])

    if os.name == "posix":
        build_button = button(bar, "Build offline", build_project)
        button(bar, "Verify receipt", check_build)


def _start_build(bar, build_button, current, d, status, run, root, folder):
    import concurrent.futures

    pool = concurrent.futures.ThreadPoolExecutor(1)
    job = pool.submit(run, root, d, folder)
    status.set("Offline build running · " + root.name)
    build_button.configure(state="disabled")

    def finish():
        if not job.done():
            bar.after(150, finish)
            return
        build_button.configure(state="normal")
        pool.shutdown(wait=False)
        status.set("Build stopped")
        receipt = job.result()
        if current()[1] is d:
            d["build_receipt"] = receipt
            d.pop("candidate", None)
        text = receipt["profile"] + " · " + ", ".join(k + " " + v for k, v in receipt["stages"].items())
        status.set(text + " · signature verified")
        msg.showinfo("Offline build", text + "\nSaved signed receipt and build log to " + str(folder))

    bar.after(150, finish)

def batch(dest, status, resume=False):
    if resume:
        destdir = choose("Select batch folder")
        job = tx.load(destdir / "batch.json")
        if not msg.askyesno("Resume download", str(job["query"])):
            return
    else:
        query = ask.askstring("Download", "Enter owner or owner/repo")
        if not query:
            return
        destdir = dest()
        job = dict(query=query, excluded=[], names=repositories(query))
        destdir.mkdir(mode=0o700)
        tx.save(destdir / "batch.json", job)
    for name in job["names"]:
        _fetch_one(job, name, destdir, resume, status)


def _fetch_one(job, name, destdir, resume, status):
    base = core.safe_name(name.replace("/", "."))
    active = job.get("replacements", {}).get(name)
    folder = destdir / (base if active is None else base + "@" + uuid.UUID(active).hex)
    recovery = resume and os.path.lexists(folder)
    if recovery:
        core.need(folder.is_dir() and folder.resolve() == folder.absolute(), "Check batch folder")
        if complete_download(folder):
            return
        token = uuid.uuid4().hex
        folder = destdir / (base + "@" + token)
    with tx.stage(folder) as temp:
        head = download(name, temp / "project")
        data = core.scan(temp / "project")
        tx.save(
            temp / "completed.json",
            dict(sha=head, manifest=core.manifest(data), folders=data["folders"], gaps=data["gaps"]),
        )
    if recovery:
        job.setdefault("replacements", {})[name] = token
        with tempfile.TemporaryDirectory(dir=destdir) as scratch:
            updated = Path(scratch) / "batch.json"
            tx.save(updated, job)
            updated.replace(destdir / "batch.json")
    status.set(summary(data))

def complete_download(folder):
    project = folder / "project"
    core.need(not project.is_symlink() and not project.is_junction(), "Linked project folder")
    record = folder / "completed.json"
    if not record.is_file():
        return False
    saved = tx.load(record)
    if "folders" not in saved or "gaps" not in saved:
        msg.showwarning(
            "Incomplete record", f"Check {folder}. Keeping the old download and fetching a fresh copy."
        )
        return False
    if not project.exists():
        return False
    data = core.scan(project)
    if any((saved["gaps"], data["gaps"])):
        return False
    return saved["folders"] == data["folders"] and saved["manifest"] == core.manifest(data)

def _arguments():
    cli = argparse.ArgumentParser(description=__doc__)
    add = cli.add_argument
    add("folder", type=Path, nargs="?")
    add("--out", type=lambda p: Path(os.path.abspath(p)))
    add("--reviewed", type=Path, help="External reviewed privacy findings for static reports only")
    add("--trace", metavar="TRUSTED_SCRIPT")
    add("--site", type=Path)
    add("--docs-root", default="docs")
    add("--candidate", type=Path)
    add("--require-docs", action="store_true", help="Block candidate on broken local documentation links")
    add(
        "--build",
        type=Path,
        metavar="NEW_FOLDER",
        help="Run an isolated trusted offline build and save a signed receipt and log",
    )
    add("--build-evidence", type=Path, help="Signed receipt.json next to build.log")
    add(
        "--candidate-test",
        metavar="TRUSTED_SCRIPT",
        help="Explicitly run this trusted relative Python script in the offline Linux copy",
    )
    add("--runner")
    add("--test")
    add("--exclude", action="append", default=[])
    add("--omit", action="append", default=[])
    add("--policy", default="Standard")
    mode = cli.add_mutually_exclusive_group()
    mode.add_argument("--review", action="store_true")
    mode.add_argument("--restore", action="store_true")
    args = cli.parse_args()
    return args


def _validate(args):
    if args.reviewed:
        core.need(args.folder and args.out and not any((
            args.build, args.runner, args.restore, args.review, args.candidate, args.trace, args.site,
        )), "Use --reviewed only with a static report")
        tx.outside(args.folder, args.reviewed.absolute())
    if args.build:
        core.need(
            args.folder
            and not any((args.build_evidence, args.runner, args.restore, args.review, args.exclude)),
            "Use a complete project with --build",
        )
    if args.require_docs or args.build_evidence:
        core.need(args.candidate, "Specify --candidate for release options")
    if args.candidate_test:
        core.need(args.candidate and not args.exclude, "Specify --candidate with a complete project")
    _validate_output(args)

def _validate_output(args):
    if args.site or args.candidate or args.trace:
        core.need(
            args.folder and args.out and not any((args.restore, args.review, args.runner)),
            "Use a folder and --out with evidence checks",
        )


def _collect_evidence(root, data, args):
    if args.build:
        from repo_auditor.offline_build import run

        tx.outside(root, args.build)
        data["build_receipt"] = run(root, data, args.build)
        print("Verified build", data["build_receipt"]["stages"])
    if args.trace:
        core.need(not args.exclude, "Use a complete inventory")
        data["trace"] = exercise(root, args.trace, data["snapshot"], trace=True)
        print("Trace:", data["trace"]["status"])
    if args.site:
        data["built_site"] = BuiltSite(args.site).report(data, args.docs_root)
    if args.candidate:
        _release_check(root, data, args)


def _release_check(root, data, args):
    if args.candidate_test:
        data["test"] = exercise(root, args.candidate_test, data["snapshot"])
    evidence = tx.load(args.build_evidence) if args.build_evidence else None
    if args.build_evidence:
        from repo_auditor.build_signing import verify

        verify(evidence, data["snapshot"], args.build_evidence.with_name("build.log").read_bytes())
    data["candidate"] = candidate(
        root, data, args.candidate, docs_required=args.require_docs, evidence=evidence
    )
    for note in data["candidate"]["advisories"]:
        print("Documentation advisory:", note)
    for reason in data["candidate"]["blockers"]:
        print("Release blocker:", reason)
    print("Source ZIP:", data["candidate"]["status"])


def _exit_status(args, data):
    if args.build and any(value != "pass" for value in data["build_receipt"]["stages"].values()):
        raise SystemExit(2)
    if args.candidate and data["candidate"]["status"] != "checks passed":
        raise SystemExit(2)
    if args.trace and data["trace"]["status"] != "passed":
        raise SystemExit(3)

def main():
    args = _arguments()
    _validate(args)
    if not args.folder:
        return desktop()
    root = Path(os.path.abspath(args.folder))
    if any((args.review, args.restore)):
        core.need(args.out, "Specify --out")
    if args.restore:
        core.restore(None, root, args.out, args.omit or None)
        return
    data = core.scan(root, args.exclude)
    if args.reviewed:
        from repo_auditor.privacy import apply_reviews
        apply_reviews(data, json.loads(args.reviewed.read_text(encoding="utf-8")))
    _collect_evidence(root, data, args)
    if args.runner:
        core.need(args.test, "Choose a script")
        spec = workflow.contract(data, args.test)
        core.need(args.runner == spec["request"], "Check runner request and test")
        outcome = exercise(root, args.test, data["snapshot"])
        print(json.dumps(dict(spec, system=outcome["system"], status=outcome["status"])))
        return
    if args.review:
        plan = core.approve(root, data, args.policy, args.omit, args.out)
        core.create(plan, core.digest(plan))
    elif args.out:
        tx.outside(root, args.out)
        core.export(data, args.out)
    print(summary(data))
    _exit_status(args, data)

if __name__=='__main__':
    try:main()
    except (ValueError,OSError) as e:raise SystemExit(str(e))
