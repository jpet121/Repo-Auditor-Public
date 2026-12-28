"""Scan a trusted project and save private reports outside it."""
import argparse,json,os
from pathlib import Path
from repo_auditor import delivery as core
from repo_auditor import transactions as tx
from repo_auditor import workflow
from repo_auditor.integrity import exercise
from repo_auditor.portfolio import templates,portfolio
from repo_auditor.public_read import repositories,download

def summary(data):
    return f"{len(data['files'])} files, {len(data['findings'])} findings, {len(data['gaps'])} gaps. Review before sharing."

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
    win.title('Repo Auditor · Public edition')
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
    table=ttk.Treeview(win,columns=('path','issue','line','decision'),show='headings')
    def sort(k):
        for i,item in enumerate(sorted(table.get_children(),key=lambda t:table.set(t,k))):
            table.move(item,'',i)
    for k,width in zip(table['columns'],(410,190,60,120)):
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
            row=[core.mask(f['path']),core.issue_label(f),f['line'],f['approval']]
            if query in str(row).lower():table.insert('','end',iid=f['id'],values=row)
        status.set(root.name+' · '+summary(d))
    def load(mode):
        if mode=='resume':
            state[:]=tx.resume(open_file('Open review.json'))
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
        ttk.Button(parent,text=label,command=fn).pack(side='left',padx=2)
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

def more(bar,bottom,current,dest,status,button):
    def test():
        root,d=current()
        entry=open_file('Trusted Python test').relative_to(root).as_posix()
        if msg.askyesno('Run offline',f'Run {entry} in a temporary Linux copy?'):
            d['test']=exercise(root,entry)
            status.set(d['test']['status'])
    button(bottom,'Run test',test)
    menu=tk.Menu(bar,tearoff=False)
    def add(label,fn):menu.add_command(label=label,command=fn)
    add('Download public projects',partial(batch,dest,status))
    add('Resume download',partial(batch,dest,status,True))
    def resume_copy():
        file=open_file('Open plan.json')
        plan=tx.load(file)['plan']
        if plan['policy']=='Distribution':
            root,d=current()
            core.need(root==Path(plan['source']) and not d.get('private'),'Select the public source first')
        workflow.continue_operation(file)
    add('Resume approved copy',resume_copy)
    add('Create blank templates',lambda:templates(*current(),dest()))
    add('Portfolio',lambda:portfolio(*current(),dest(),{current()[0].name:current()}))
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
    add('Verify reviewed copy',lambda:msg.showinfo('Integrity',workflow.regression(choose('Reviewed copy'))))
    ttk.Menubutton(bar,text='More',menu=menu).pack(side='left')


def batch(dest,status,resume=False):
    if resume:
        destdir=choose('Select batch folder')
        job=tx.load(destdir/'batch.json')
        if not msg.askyesno('Resume download',str(job['query'])):return
    else:
        query=ask.askstring('Download','Enter owner or owner/repo')
        if not query:return
        destdir=dest()
        job=dict(query=query,excluded=[],names=repositories(query))
        destdir.mkdir(mode=0o700)
        tx.save(destdir/'batch.json',job)
    for name in job['names']:
        folder=destdir/name.replace('/','.')
        if resume and (folder/'completed.json').is_file():
            saved=tx.load(folder/'completed.json')
            if saved['manifest']==core.manifest(core.scan(folder/'project')):continue
            folder=destdir/(folder.name+'-new')
        with tx.stage(folder) as temp:
            head=download(name,temp/'project')
            data=core.scan(temp/'project')
            tx.save(temp/'completed.json',dict(sha=head,manifest=core.manifest(data)))
            status.set(summary(data))

def main():
    cli=argparse.ArgumentParser(description=__doc__)
    add=cli.add_argument
    add('folder',type=Path,nargs='?')
    add('--out',type=lambda p:Path(os.path.abspath(p)))
    add('--runner')
    add('--test')
    add('--exclude',action='append',default=[])
    add('--omit',action='append',default=[])
    add('--policy',default='Standard')
    mode=cli.add_mutually_exclusive_group()
    mode.add_argument('--review',action='store_true')
    mode.add_argument('--restore',action='store_true')
    args=cli.parse_args()
    if not args.folder:return desktop()
    root=Path(os.path.abspath(args.folder))
    if any((args.review,args.restore)):core.need(args.out,'Specify --out')
    if args.restore:
        core.restore(None,root,args.out,args.omit or None)
        return
    data=core.scan(root,args.exclude)
    if args.runner:
        core.need(args.test,'Choose a script')
        spec=workflow.contract(data,args.test)
        core.need(args.runner==spec['request'],'Check runner request and test')
        outcome=exercise(root,args.test,data['snapshot'])
        print(json.dumps(dict(spec,system=outcome['system'],status=outcome['status'])))
        return
    if args.review:
        plan=core.approve(root,data,args.policy,args.omit,args.out)
        core.create(plan,core.digest(plan))
    elif args.out:
        tx.outside(root,args.out)
        core.export(data,args.out)
    print(summary(data))

if __name__=='__main__':
    try:main()
    except (ValueError,OSError) as e:raise SystemExit(str(e))
