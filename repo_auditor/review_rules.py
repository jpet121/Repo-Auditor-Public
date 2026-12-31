from repo_auditor.dynamic_review import runtime_read, literal
"""Context is evidence for triage, never permission to delete or publish."""
import ast
import re
from pathlib import PurePosixPath


def context(key, raw):
    path = PurePosixPath(key.lower())
    parts = set(path.parts[:-1])
    if parts & {"fixtures", "fixture", "testdata", "syntax-tests"} or (
        "resources" in parts and parts & {"test", "inline", "invalid", "valid"}
    ):
        return "fixture"
    if (
        parts & {"dist", "generated", "vendor"}
        or path.name.endswith((".min.js", ".map"))
        or (b"do not edit" in raw[:512].lower() and b"generated" in raw[:512].lower())
    ):
        return "generated"
    return _ordinary_context(parts, path)


def scoped_reads(tree, source):
    """Resolve imports against CPython's lexical scopes without executing code."""
    import symtable

    try:
        root = symtable.symtable(source, "<review>", "exec")
    except SyntaxError:
        # A malformed fixture can still have a usable AST.
        return {}

    parents = {}
    tables = {}
    reads = {}

    _collect_symbols(parents, reads, root, tables)
    result = {}

    _visit_scopes(parents, reads, result, root, tables, tree)
    return _resolve_imports(parents, reads, result, root)


def _ordinary_context(parts, path):
    if parts & {"example", "examples", "samples", "demo"}:
        return "example"
    if parts & {"test", "tests", "spec"} or path.name.startswith("test_") or path.name.endswith("_test.py"):
        return "test"
    if parts & {"doc", "docs"} or path.suffix in {".md", ".rst"}:
        return "documentation"
    return "source"


def _symbol_owner(enclosing, name, root, symbol, table):
    owner = table
    if symbol.is_global():
        return root
    if symbol.is_free():
        for parent in reversed(enclosing):
            if parent.get_type() == "class":
                continue
            if name in parent.get_identifiers() and parent.lookup(name).is_local():
                owner = parent
                break

    return owner


def _quoted_annotations(names, node):
    for value in ast.walk(node):
        if isinstance(value, ast.Constant) and isinstance(value.value, str):
            try:
                expr = ast.parse(value.value, mode="eval")
            except (SyntaxError, ValueError):
                continue
            names.update(v.id for v in ast.walk(expr) if isinstance(v, ast.Name))


def _bind_annotations(names, parents, reads, table):
    for name in names:
        for owner in reversed(parents[table] + [table]):
            if owner != table and owner.get_type() == "class":
                continue
            if name in owner.get_identifiers() and owner.lookup(name).is_local():
                reads[owner].add(name)
                break


def _namespace_read(node, reads, root, table):
    lookup = runtime_read(node)
    if lookup and lookup[1]:
        owner = root if lookup[0] == "globals" else table
        reads[owner].add(lookup[1])


def _update_exports(node, reads, table):
    arg = node.args[0]
    if node.func.attr == "append":
        reads[table].add(literal(arg))
    if node.func.attr == "extend" and isinstance(arg, (ast.List, ast.Tuple)):
        reads[table].update(map(literal, arg.elts))


def _export_call(node, reads, table):
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
        obj = node.func.value
        if isinstance(obj, ast.Name) and obj.id == "__all__" and node.args:
            _update_exports(node, reads, table)


def _export_strings(node, reads, table):
    reads[table].update(
        v.value for v in ast.walk(node.value) if isinstance(v, ast.Constant) and isinstance(v.value, str)
    )


def _export_assignment(node, reads, table):
    if isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
        targets = node.targets if isinstance(node, ast.Assign) else [node.target]
        if node.value and any(isinstance(t, ast.Name) and t.id == "__all__" for t in targets):
            _export_strings(node, reads, table)


def _signature_annotations(annotation, node, table):
    if hasattr(node, "args"):
        annotation(node.returns, table)
        for arg in ast.iter_child_nodes(node.args):
            if isinstance(arg, ast.arg):
                annotation(arg.annotation, table)


def _nonlocal_read(name, names, parents, reads, table):
    for parent in reversed(parents[table]):
        if parent.get_type() != "class" and name in parent.get_identifiers() and parent.lookup(name).is_local():
            if name in reads[parent]:
                names.add(name)
            break


def _resolve_aliases(names, node, parents, reads, root, table):
    for alias in node.names:
        name = alias.asname or alias.name.partition(".")[0]
        if name not in table.get_identifiers():
            continue
        symbol = table.lookup(name)
        if symbol.is_declared_global() and name in reads[root]:
            names.add(name)
        if symbol.is_nonlocal():
            _nonlocal_read(name, names, parents, reads, table)


def _resolve_imports(parents, reads, result, root):
    resolved = {}
    for node, (local, table) in result.items():
        names = local.copy()
        _resolve_aliases(names, node, parents, reads, root, table)
        resolved[node] = names
    return resolved


def _collect_symbols(parents, reads, root, tables):
    def collect(table, enclosing):
        tables[(table.get_name(), table.get_lineno())] = table
        parents[table] = enclosing
        reads[table] = set()
        for symbol in table.get_symbols():
            if not symbol.is_referenced():
                continue
            name = symbol.get_name()
            owner = _symbol_owner(enclosing, name, root, symbol, table)
            reads[owner].add(name)
        for child in table.get_children():
            collect(child, enclosing + [table])

    collect(root, [])


def _visit_scopes(parents, reads, result, root, tables, tree):
    def annotation(node, table):
        if node is None:
            return
        names = {v.id for v in ast.walk(node) if isinstance(v, ast.Name)}
        _quoted_annotations(names, node)
        _bind_annotations(names, parents, reads, table)

    def visit(node, table):
        _namespace_read(node, reads, root, table)
        _export_call(node, reads, table)
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            result[node] = (reads[table], table)
            return
        _export_assignment(node, reads, table)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            _signature_annotations(annotation, node, table)
            table = tables.get((node.name, node.lineno), table)
        if isinstance(node, ast.AnnAssign):
            annotation(node.annotation, table)
        for child in ast.iter_child_nodes(node):
            visit(child, table)

    visit(tree, root)
