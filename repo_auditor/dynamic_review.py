"""Detect runtime-dependent references without evaluating project code."""
import ast


def literal(node):
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left, right = literal(node.left), literal(node.right)
        if left is not None and right is not None:
            return left + right
    return None


def runtime_read(node):
    """Identify known mapping reads. A write is not a use."""
    if isinstance(node, ast.Subscript) and isinstance(node.ctx, ast.Load):
        obj, key = node.value, node.slice
    elif _mapping_get(node):
        obj, key = node.func.value, node.args[0]
    elif _attribute_read(node):
        return _module_attribute(node)
    else:
        return None
    return _namespace(key, obj)


def dynamic_sites(tree):
    aliases = _import_aliases(tree)
    for node in ast.walk(tree):
        lookup = runtime_read(node)
        if lookup and lookup[1] is None:
            yield node.lineno, "namespace lookup"
        if not isinstance(node, ast.Call):
            continue
        name = _qualified_name(aliases, node)
        yield from _call_sites(name, node)


def _namespace(key, obj):
    if (
        isinstance(obj, ast.Call)
        and not obj.args
        and isinstance(obj.func, ast.Name)
        and obj.func.id in {"globals", "locals", "vars"}
    ):
        return obj.func.id, literal(key)
    return None


def _mapping_get(node):
    return (
        isinstance(node, ast.Call)
        and node.args
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "get"
    )


def _attribute_read(node):
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "getattr"
        and len(node.args) >= 2
    )


def _module_attribute(node):
    obj, key = node.args[:2]
    if isinstance(obj, ast.Subscript) and ast.unparse(obj) == "sys.modules[__name__]":
        return "globals", literal(key)
    return None


def _module_alias(aliases, item):
    for a in item.names:
        if a.name in {"importlib", "importlib.metadata"}:
            aliases[a.asname or "importlib"] = a.name if a.asname else "importlib"


def _import_aliases(tree):
    aliases = {"__import__": "__import__"}
    for item in ast.walk(tree):
        if isinstance(item, ast.Import):
            _module_alias(aliases, item)
        if isinstance(item, ast.ImportFrom) and item.module in {"importlib", "importlib.metadata"}:
            for a in item.names:
                aliases[a.asname or a.name] = item.module + "." + a.name

    return aliases


def _qualified_name(aliases, node):
    func = node.func
    tail = ""
    while isinstance(func, ast.Attribute):
        tail = "." + func.attr + tail
        func = func.value
    if not isinstance(func, ast.Name):
        return None
    name = aliases.get(func.id, func.id) + tail

    return name


def _call_sites(name, node):
    if name in {"__import__", "importlib.import_module"}:
        target = literal(node.args[0]) if node.args else None
        yield node.lineno, "literal import" if target else "computed import"
    elif name in {"eval", "exec", "importlib.metadata.entry_points"}:
        yield node.lineno, name
