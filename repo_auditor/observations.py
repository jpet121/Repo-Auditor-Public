"""Run a trusted script inside the existing Linux offline runner.

Observations are diagnostic only. Code under test can alter its own tracer.
"""
WORKER = r"""
import json, os, runpy, sys, resource
resource.setrlimit(resource.RLIMIT_FSIZE, (2097152,2097152))
hits = set()
def trace(frame, event, arg):
    if event == 'line' and len(hits)<60000:
        name = frame.f_code.co_filename
        if name.startswith('/project/'):
            hits.add((name[9:],frame.f_lineno))
    return trace
entry = os.path.abspath(sys.argv[1])
sys.argv = [entry]
sys.path[:0] = [os.path.dirname(entry),'/project','/project/src']
stream = os.fdopen(os.dup(1),'w')
with open(os.devnull,'w') as sink:
    os.dup2(sink.fileno(), 1)
    sys.settrace(trace)
    try:
        runpy.run_path(entry,run_name='__main__')
    finally:
        sys.settrace(None)
        print(json.dumps(sorted(hits)),file=stream,flush=True)
"""


def summarize(stream, report):
    import json

    stream.seek(0)
    try:
        rows = json.loads(stream.read(2097153))
        hits = _line_hits(report, rows)
    except (ValueError, TypeError, RecursionError):
        return dict(complete=False)
    sites = [
        dict(path=k, **site, reached=(k, site["line"]) in hits)
        for k, file in report["files"].items()
        for site in file.get("runtime_sites", [])
    ]
    return dict(
        complete=bool(hits) and len(hits) < 60000,
        files=sorted({k for k, line in hits}),
        sites=sites,
        scope="Observed Python lines in one process. No proof of full coverage.",
    )


def _line_hits(report, rows):
    hits = {(k, line) for k, line in rows if isinstance(k, str) and k in report["files"] and type(line) is int}

    return hits
