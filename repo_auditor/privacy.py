"""Classify occurrences before grouping. Never include matched text in findings."""
from pathlib import PurePosixPath
import ast
import base64
import json
import re
import tomllib

PUBLIC = 'Public metadata'
HOLD = 'Privacy review'
CONTEXT = 'Pattern context'
VETO = {'Private file','Credential risk','Personal data','Account assumption',HOLD}
EMAIL = re.compile(r'[\w.+%-]{1,128}@[\w.-]+\.\w+')
KEY = re.compile(r'-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY(?: BLOCK)?-----',re.I)
STRONG = re.compile(r'gh[pousr]_\w{12}|github_pat_|AKIA[A-Z0-9]{16}|://[^/\s:]+:[^/\s]+@',re.I)
BEARER = re.compile(r'\bbearer[ \t]+[a-zA-Z0-9._~+/=-]{16,}',re.I)
ASSIGN = re.compile(r'''(?i)(?<![\w])(?:[\w-]{1,64}[_-])?(?:password|passwd|token|cookie|secret|api[_-]?key|access[_-]?key|client[_-]?secret)["']?\s*[:=]\s*["']?([\w./+~-]{6,})''')
SOURCE = {'.py','.js','.ts','.jsx','.tsx','.java','.go','.rs','.rb','.c','.cpp','.h','.php','.cs','.jsp'}
DOCS = {'.rst','.md','.rdoc','.adoc'}
CONTACT_DOCS = {'security','code-of-conduct','contributing','conduct','support'}


def file_policy(key, raw):
    path = PurePosixPath(key.lower())
    name = path.name
    if name == ".env.example" and re.fullmatch(rb"(?:[A-Za-z_]\w*=\r?\n)*(?:[A-Za-z_]\w*=)?", raw):
        return None
    if name == ".npmrc" and re.fullmatch(
        rb"(?:(?:package-lock|save-exact|engine-strict|fund|audit|ignore-scripts|strict-peer-dependencies)=(?:true|false)[ \t]*(?:\r?\n|$)|[ \t]*\r?\n)+",
        raw,
    ):
        return None
    if name in {".netrc", "_netrc", ".npmrc", ".pypirc", "id_ed25519", "id_dsa", "id_ecdsa"}:
        return "Private file"
    if _public_key(name, raw):
        return PUBLIC
    return _sensitive_path(name, path, raw)


def contact_fields(path, text):
    """Recognize only author fields, without granting permission to the rest of a manifest."""
    if "@" not in text:
        return set()
    try:
        if path.name == "package.json":
            data = json.loads(text)
        elif path.name in {"cargo.toml", "cargo.toml.orig", "pyproject.toml"}:
            data = _toml_author_table(text)
        else:
            return set()
        if not isinstance(data, dict):
            return set()
        from collections import Counter

        allowed = _author_addresses(data)
        # A duplicate in an unrelated field must not inherit author status.
        counts = Counter(EMAIL.findall(text))
        return {s for s in allowed if counts[s] == allowed[s]}
    except (ValueError, RecursionError):
        return set()


def personal(path, line, match, fields, previous):
    value = match[0]
    start = match.start()
    before = line[max(0, start - 160) : start]
    stem = path.stem.replace("_", "-")
    result = _profile_link(line, path, value) or _network_example(line, path, previous, value)
    if result:
        return result
    if value.startswith("@"):
        return _email_context(before, fields, line, match, path, previous, stem, value)
    return (
        _test_path(line, path, value)
        or _generic_path(before, line, path, value)
        or _subnet(line, path, value)
        or _route(before, line, match, path, value)
        or _local_identifier(path, value)
    )


# Redact only verified checksum fields or explicitly abbreviated key bodies
# from the pattern pass. Preserve offsets and scan every other character.
TRUNCATED_KEY = re.compile(
    r'-----BEGIN ((?:RSA |EC )?PRIVATE KEY)-----(?:\r?\n|\\n)'
    r'(?:[A-Za-z0-9+/]{0,8}\.\.\.(?:\r?\n|\\n)){1,4}-----END \1-----')
RECORD_ROW = re.compile(r'^([^,\n]+),sha256=([\w-]{43}),(\d+)$',re.M)


def inspect_text(key, text, person, secret, flag, files=None):
    text = text.replace("\r\n", "\n")
    path = PurePosixPath(key.lower())
    fields = contact_fields(path, text)
    seen = set()

    def emit(category, reason, line):
        if (category, reason) not in seen:
            flag(category, line, reason)
            seen.add((category, reason))

    text = _mask_checked_fields(emit, files, path, text)
    legacy = set()
    offset = 0
    expressions = None
    enums = set()
    fence = None
    previous = ""
    lines = text.split("\n")
    for i, line in enumerate(lines, 1):
        fence = _next_fence(fence, line, path)
        _scan_identifiers(emit, fields, i, line, path, person, previous)
        for m in ASSIGN.finditer(line):
            for old in secret.finditer(m[0]):
                legacy.add(offset + m.start() + old.start())
            token = m[1]
            if path.suffix in {".py", ".pyw", ".pyi"} and expressions is None:
                expressions, enums = _python_expressions(text)
            syntax = line[m.start() : m.end() + 2]
            reason = _assignment_context(
                enums, expressions, fence, i, line, m, offset, path, syntax, text, token
            )
            if reason:
                emit(CONTEXT, reason, i)
            else:
                emit("Credential risk", "credential assignment", i)
        previous = line[-160:] if "@" not in line else ""
        offset += len(line) + 1
    _scan_legacy(emit, expressions, legacy, lines, path, secret, text)


def _public_key(name, raw):
    if name.endswith((".key", ".pem", ".crt", ".cer", ".pub")):
        # Permit only CA inventory headers interleaved with complete public blocks.
        cleaned = re.sub(
            rb"(?m)^# (?:Issuer|Label|Subject|Serial|(?:MD5|SHA1|SHA256) Fingerprint): [^\r\n]*\r?$", b"", raw
        )
        if b"PRIVATE KEY" not in raw and re.fullmatch(
            rb"\s*(?:-----BEGIN (CERTIFICATE|PUBLIC KEY|RSA PUBLIC KEY)-----\s+[a-zA-Z0-9+/=\s]+-----END \1-----\s*)+",
            cleaned,
        ):
            return PUBLIC
        if re.fullmatch(
            rb"\s*-----BEGIN PGP PUBLIC KEY BLOCK-----[A-Za-z0-9+/=\s:-]+-----END PGP PUBLIC KEY BLOCK-----\s*",
            raw,
        ):
            return PUBLIC


def _private_name(name, path, raw):
    if re.search(r"id_rsa|\.(?:key|log|pem|db|sqlite3?|pfx|p12|kdbx)$|\.env(?:\.|$)", name):
        return "Private file"
    if (
        name == "history"
        and raw.startswith((b"History\n", b"History\r\n"))
        and re.search(rb"(?m)^\d{4}[/.-]\d\d[/.-]\d\d: ", raw)
    ):
        return None
    if re.search(r"credential|history|session", str(path)):
        if path.suffix in SOURCE or path.suffix in DOCS:
            return None
        return "Private file"
    return None


def _author_addresses(data):
    from collections import Counter

    allowed = Counter()
    for field in ("author", "authors", "maintainers", "contributors"):
        values = data.get(field, [])
        for item in values if isinstance(values, list) else [values]:
            value = item.get("email", "") if isinstance(item, dict) else item
            if isinstance(value, str):
                allowed.update(EMAIL.findall(value))
    return allowed


def _work_credit(before, line, match, path, stem):
    if "license" in stem and re.fullmatch(r"[^<>]+ by [^<>]+ <[\w.+%-]+@[\w.-]+>", line):
        return PUBLIC, "licensed work credit"
    if re.search(r"(?i)\b(?:contributed|written) by [^<>]{1,80}<[^<>]+$", before):
        return PUBLIC, "named contributor"
    if path.name == "metadata" and re.fullmatch(r"\* [^<>]+ <[\w.+%-]+@[\w.-]+> \d{4}-\d{0,4}", line):
        return PUBLIC, "maintainer timeline"
    if "mailing list" in before.lower() and "<https://" in line[match.end() :]:
        return PUBLIC, "project mailing list"


def _versions(before, domain, line, match):
    if not re.fullmatch(r"\d+\.\d+\.\d+\.\d+", domain) and re.fullmatch(
        r"v?\d+(?:\.\d+)+(?:-[a-z0-9.-]+)?", domain
    ):
        return CONTEXT, "version reference"
    if re.fullmatch(r"\d+\.x", domain) and before.count("`") % 2 and line[match.end() :].startswith("`"):
        return CONTEXT, "version range"


def _git_remote(before, line, match):
    if (
        before.endswith("git")
        and re.search(r"(?:^|\s)git$", before)
        and re.match(r":[\w.-]+/[\w./-]+\.git\b", line[match.end() :])
    ):
        return CONTEXT, "Git remote"
    if re.search(r"\bgit clone git$", before) and re.match(r":[\w.-]+/[\w.-]+(?:\s|$)", line[match.end() :]):
        return CONTEXT, "Git clone remote"


def _asset_reference(before, domain, line, path):
    if path.suffix in DOCS and re.fullmatch(r"\s*(?:v8|zlib|openssl)@\d+(?:\.\d+){2,3}[-.\w]*\s*", line):
        return CONTEXT, "runtime version"
    if (
        path.suffix in DOCS
        and re.fullmatch(r"[1234]x\.(?:png|jpg|webp)", domain)
        and re.search(r'<img\s+src="https://[^"]+/[\w.-]+$', before)
    ):
        return CONTEXT, "image resolution suffix"


def _example_address(before, domain, line, path):
    if (
        path.suffix in SOURCE | DOCS
        and re.search(r"://:(?:key|token)_\d{4}…?$", before)
        and re.search(r"example:|format like |…@", line, re.I)
    ):
        return CONTEXT, "example URI placeholder"
    if domain.endswith((".example.com", ".example.net", ".example.org")):
        return CONTEXT, "reserved example subdomain"
    if domain in {"example.com", "example.org", "example.net"} or domain.endswith((".invalid", ".example")):
        return CONTEXT, "reserved example domain"


def _module_author(line, path, previous):
    if (
        path.suffix == ".py"
        and line.count("@") == 1
        and re.fullmatch(
            r"""__(?:author|author_email|email|maintainer|maintainer_email)__\s*=\s*(['"])[^'"]+\1\s*""", line
        )
    ):
        return PUBLIC, "module author metadata"
    if (
        path.suffix == ".py"
        and re.fullmatch(r"\s*#\s*(?:Original )?Author:\s*[^@]+", previous)
        and re.fullmatch(r"\s*#\s*[\w.+%-]+@[\w.-]+\s*", line)
    ):
        return PUBLIC, "module author credit"


def _package_contact(address, fields, line, path):
    if address in fields:
        return PUBLIC, "declared package contact"
    if (
        path.name == "metadata"
        and path.parent.name.endswith(".dist-info")
        and re.match(r"^(?:Author|Maintainer)(?:-email)?:", line, re.I)
    ):
        return PUBLIC, "distribution contact"


def _maintainer(before, line, path):
    if (
        path.name == "setup.cfg"
        and re.match(r"(?i)^\s*(author|maintainer)_email\s*=", line)
        or path.name == "citation.cff"
        and re.match(r"(?i)^\s*email:", line)
        or re.search(r"(?i)\bthis (document|package|project) is maintained by\b", before)
    ) and line.count("@") == 1:
        return PUBLIC, "declared maintainer"


def _attribution(before, line, stem):
    if (
        line.count("@") == 1
        and re.search(r"(?i)\b(?:copyright|spdx-filecopyrighttext)\b|©", before)
        and not re.search(r"(?i)private|personal|recipient|customer", line)
    ):
        return PUBLIC, "copyright attribution"
    if (
        stem in {"authors", "contributors"}
        and re.search(r"<[\w.+%-]+$", before)
        and not re.search(r"(?i)private|personal|customer", line)
    ):
        return PUBLIC, "contributor credit"


def _issue_contact(line, path):
    if str(path) in {
        ".github/issue_template/config.yml",
        ".github/issue_template/config.yaml",
    } and re.fullmatch(r"\s*url:\s*(?:mailto:)?[\w.+%-]+@[\w.-]+\s*", line, re.I):
        return PUBLIC, "issue tracker contact"


def _project_contact(before, line, previous, stem):
    if (
        stem in CONTACT_DOCS
        and line.count("@") == 1
        and re.search(
            r"(?i)contact|report|enforcement|project team|security|e-?mail|reach out|mailing list",
            previous + " " + before if re.fullmatch(r"\s*<?(?:mailto:)?[\w.+%-]+", before) else before,
        )
        and not re.search(r"(?i)private|personal|customer|victim|complainant|employee", line)
    ):
        return PUBLIC, "project contact"


def _aliases(domain, path):
    if domain == "users.noreply.github.com":
        return PUBLIC, "masked contributor address"
    if path.name == ".mailmap":
        return HOLD, "contributor aliases"
    return "Personal data", "unclassified email"


def _email_context(before, fields, line, match, path, previous, stem, value):
    domain = value[1:].rstrip(".").lower()
    local = re.search(r"[\w.+%-]+$", before)
    address = (local[0] if local else "") + value
    result = _address_syntax(before, domain, line, match, path, previous)
    if result:
        return result
    if (
        line.count("@") == 1
        and not re.search(r"private|customer|personal|recipient", line, re.I)
        and (path.suffix in SOURCE | DOCS or path.name == "metadata")
    ):
        result = _work_credit(before, line, match, path, stem)
        if result:
            return result
    return _contact_role(address, before, domain, fields, line, path, previous, stem)


def _profile_link(line, path, value):
    if (
        value.lower() == "linkedin.com/in/"
        and path.suffix in DOCS
        and re.fullmatch(
            r"\s*[-*] \[LinkedIn Profile\]\(https://(?:www\.)?linkedin\.com/in/[\w-]+/?\)\s*", line, re.I
        )
    ):
        return PUBLIC, "published profile link"


def _network_example(line, path, previous, value):
    if (
        value.startswith("192.168.")
        and path.suffix == ".py"
        and "127.0." in line
        and re.search(r"\b2001:0?db8:", line, re.I)
        and previous.strip().endswith(".print(")
    ):
        return CONTEXT, "network formatting example"


def _test_path(line, path, value):
    if (
        path.suffix == ".py"
        and value in {"/home/u", "/home/user"}
        and (
            re.fullmatch(r"""\s*#\s*['"]/tmp/[\w/.-]+/home/user/[\w-]+['"]\s*""", line)
            or re.fullmatch(
                r"""\s*path=Path\("/home/\w+/\w+/lib/site-packages/\w+/tests/test_\w+\.py"\),\s*""", line
            )
        )
    ):
        return CONTEXT, "example test path"


def _generic_path(before, line, path, value):
    if value == "/home/user" and not re.search(r"(?i)documents|desktop|\.ssh|\.aws|private|password", line):
        if (path.suffix == ".py" and re.search(r"absolute path: |^\s*#\s*path = ", before)) or (
            path.name == "metadata" and before.startswith("INFO:") and "watch for changes" in before
        ):
            return CONTEXT, "generic example path"


def _subnet(line, path, value):
    if (
        path.suffix == ".py"
        and value.startswith("192.168.")
        and re.fullmatch(
            r"\s*(?:Example: )?returns (?:True|False) if ip = 192\.168\.\d+\.\d+ and net = 192\.168\.\d+\.\d+/\d+\s*",
            line,
        )
    ):
        return CONTEXT, "subnet calculation example"


def _route(before, line, match, path, value):
    if (
        value.startswith("/users/")
        and not line[match.end() :].lower().startswith(("/.ssh", "/.aws", "/documents/", "/desktop/"))
        and (
            re.fullmatch(r"/users/\d+(?:-\d+)?", value)
            or re.search(
                r'\b(?:GET|POST|PUT|DELETE|PATCH) $|\broute\(["\x27]$|https?://[^/\s]+$|\.(?:get|post|put|delete)\(["\x27]$',
                before,
            )
        )
    ):
        return CONTEXT, "route reference"
    if value == "/home/runner" and str(path).startswith(".github/workflows/"):
        return CONTEXT, "hosted runner path"


def _local_identifier(path, value):
    if (
        value.startswith("192.168.")
        and path.suffix in SOURCE
        and {"test", "tests", "testdata", "fixtures"}.intersection(path.parts)
    ):
        return HOLD, "private network example"
    return "Personal data", "local path or personal identifier"


def _mask_checked_fields(emit, files, path, text):
    if path.suffix in DOCS and "PRIVATE KEY" in text:

        def abbreviated(m):
            emit(CONTEXT, "abbreviated key example", text.count("\n", 0, m.start()) + 1)
            return re.sub(r"[^\r\n]", " ", m[0])

        text = TRUNCATED_KEY.sub(abbreviated, text)
    if files and path.name == "record" and path.parent.name.endswith(".dist-info"):

        def checksum(m):
            entry = files.get(m[1])
            if entry and str(entry["size"]) == m[3]:
                digest = base64.urlsafe_b64encode(bytes.fromhex(entry["sha256"])).decode().rstrip("=")
                if digest == m[2]:
                    return m[1] + ",sha256=" + " " * 43 + "," + m[3]
            return m[0]

        text = RECORD_ROW.sub(checksum, text)
    if path.suffix == ".py" and "://" in text:
        # Match angle-bracket metavariables and literal example output only.
        pattern = re.compile(
            r"""://<username>:<password>@|(?m:^[ \t]*#\s*["']https?://username:password@(?=[\w.-]+:\d+/path\?query#fragment["']\s*$))"""
        )

        def placeholder(m):
            emit(CONTEXT, "URL documentation placeholder", text.count("\n", 0, m.start()) + 1)
            return " " * len(m[0])

        text = pattern.sub(placeholder, text)
    return text


def _python_expressions(text):
    enums = set()
    expressions = set()
    try:
        tree = ast.parse(text)
    except (ValueError, SyntaxError, RecursionError):
        pass
    else:
        enums = _enum_lines(tree)
        expressions = {
            (v.lineno, v.col_offset)
            for v in ast.walk(tree)
            if isinstance(v, (ast.Name, ast.Attribute, ast.Subscript, ast.Call))
            and isinstance(getattr(v, "ctx", ast.Load()), ast.Load)
        }
    return expressions, enums


def _declaration(line, path):
    if path.suffix == ".py" and (
        re.fullmatch(r"""\s*\w+\s*=\s*(['"])cookie\1 (?:not )?in \w+\s*""", line)
        or re.fullmatch(r"\s*:param \w+: (?:Disable|Enable|Optional|Required) [\w ,.-]+", line)
    ):
        return "Python membership or parameter documentation"
    if path.name.endswith(".d.ts") and (
        re.fullmatch(r"\s*(?:readonly )?\w+: (?:string|unknown|boolean);\s*", line)
        or re.fullmatch(r"\s*(?:export )?type \w+<\w+, Token = unknown> = [\w &<>]+;\s*", line)
    ):
        return "TypeScript declaration"


def _binding(fence, line, path):
    if (path.suffix in {".js", ".mjs", ".cjs", ".ts"} or fence in {"js", "javascript", "ts"}) and re.fullmatch(
        r"""\s*(?:(?:var|let|const) )?(?:cookie|token|secret|password)\s*=\s*(?:undefined|\w+\[\w+\]\(\)|(?:req|request)\.headers\.\w+|require\(['"]cookie['"]\));?\s*""",
        line,
    ):
        return "JavaScript binding"


def _native_parameter(line, m, offset, path, text):
    if (
        path.suffix in {".h", ".c"}
        and re.fullmatch(r"\s*password\s*:\s*\w+ password \(NULL for [\w ]+\)\s*", line)
        and text.rfind("/*", 0, offset) > text.rfind("*/", 0, offset)
    ):
        return "C parameter documentation"
    if path.suffix == ".go" and re.match(r'secret":\s*secret\s*[,}]', line[m.start() :]):
        return "Go map value"


def _declaration_context(fence, line, m, offset, path, text):
    return (
        _declaration(line, path)
        or _binding(fence, line, path)
        or _native_parameter(line, m, offset, path, text)
    )


def _documented_call(enums, fence, i, line, m):
    if i in enums and re.fullmatch(r"""\s*(cookie|apiKey)\s*=\s*(['"])\1\2\s*""", line):
        return "enum member"
    if fence in {"python", "py"} and re.match(r"\w+\s*=\s*\w+\.\w+\(", line[m.start() :]):
        return "documented method call"


def _schema(line, m, path):
    if path.suffix == ".py" and (
        re.match(
            r"""["']?(?:password|api_key)["']:\s*(?:\w+\.)?(?:password|api_key)\s*[,}]""", line[m.start() :]
        )
        or re.fullmatch(r"\s*password: (?:SecretStr|SecretBytes)\s*", line)
        or re.match(r"\s*(?:password: password|client_secret: optional) string\. ", line)
    ):
        return "Python schema or example mapping"


def _source_expression(line, m, path):
    if path.suffix in {".js", ".cjs", ".mjs"} and re.match(
        r"""(?:cookie\s*=\s*function\s*\(|cookie\s*=\s*require\(['"]cookie['"]\)|(?:token|cookie)\s*=\s*[\w.]+\(|password\s*=\s*\w+\.auth\.password\b|secret\s*=\s*this\.\w+\.secret\s*;)""",
        line[m.start() :],
    ):
        return "JavaScript expression"
    if path.suffix == ".rs" and re.fullmatch(r"\s*let (?:mut )?[a-zA-Z_]\w*\s*=\s*self\.\w+;\s*", line):
        return "Rust field reference"


def _expression_context(enums, fence, i, line, m, path):
    return (
        _documented_call(enums, fence, i, line, m)
        or _schema(line, m, path)
        or _source_expression(line, m, path)
    )


def _native_type(path, syntax):
    if path.suffix == ".rs" and re.match(
        r"(?i)token:\s*(?:TokenTree|TokenStream|Ident|Literal|TokenKind)\b", syntax
    ):
        return "language type"
    if path.suffix == ".go" and re.match(r"(?i)[\w-]+:\s*os\.Getenv\(", syntax):
        return "environment lookup"


def _version_or_expression(expressions, i, line, m, path, token):
    if (
        path.name in {"package-lock.json", "package.json", "npm-shrinkwrap.json"}
        and re.fullmatch(r"[~^]?\d+\.\d+\.\d+", token)
        and m[0].lower().startswith('cookie"')
    ):
        return "dependency version"
    if expressions and not STRONG.search(token) and (i, len(line[: m.start(1)].encode())) in expressions:
        return "Python expression"


def _placeholder(line, m, path, token):
    if (
        token.lower() in {"your_api_key", "your-api-key", "your_token", "your_password", "replace_me"}
        and path.suffix in DOCS
        and (m.end() == len(line) or line[m.end()] in " \t\r'\"`")
    ):
        return "documentation placeholder"


def _value_context(expressions, i, line, m, path, syntax, token):
    return (
        _native_type(path, syntax)
        or _version_or_expression(expressions, i, line, m, path, token)
        or _placeholder(line, m, path, token)
    )


def _parameter(current, line_no, lines, m):
    if (
        re.fullmatch(r"\s*:param \w+:", current)
        and "\n" in m[0]
        and re.match(r"\s*(?:Optional|Required) \w+ ", lines[line_no])
    ):
        return "parameter description"
    if re.fullmatch(r"\s*\w+Token\s*=\s*tokens\[\w+(?: [+-] \d+)?\]\s*", current):
        return "indexed token read"


def _method_reference(m, text):
    prefix = text[: m.start()].rsplit("\n", 1)[-1]
    if re.fullmatch(r"\s*self\._\w*", prefix) and re.match(
        r"\w+\s*=\s*\w+\(\w+\)\s*$", text[m.start() :].partition("\n")[0]
    ):
        return "Python method assignment"
    if re.search(r"\n\s*:(?:return|raises)\b", m[0]):
        return "Python documentation directive"


def _python_block(expressions, line_no, m, prefix):
    if (
        re.search(r":\s*\n", m[0])
        and (re.match(r"\s*(?:if |elif |class |while )", prefix) or re.match(r"\s*:return:\s*$", prefix))
        and not re.search(r"""['"]""", m[0])
    ):
        return "Python block or return directive"
    if expressions and (line_no, len((m[0][:-6]).encode())) in expressions:
        return "Python expression"


def _python_signature(expressions, line_no, lines, m, path, text):
    if path.suffix == ".py":
        prefix = text[: m.start()].rsplit(chr(10), 1)[-1]
        current = lines[line_no - 1]
        return (
            _parameter(current, line_no, lines, m)
            or _method_reference(m, text)
            or _python_block(expressions, line_no, m, prefix)
        )


def _annotation_or_cookie(line_no, lines, m, path):
    if (
        path.suffix in DOCS
        and re.fullmatch(r"\s*(?:var|let|const) \w+Cookie = cookie\.serialize\(.*\);\s*", lines[line_no - 1])
        and m[0] == "Cookie = cookie"
    ):
        return "cookie serialization"
    if path.suffix == ".py" and re.fullmatch(r"\s*_?token: object\s*", lines[line_no - 1]):
        return "Python type annotation"


def _parser_symbol(m, path, text):
    if (
        path.suffix == ".c"
        and text[max(0, m.start() - 2) : m.start()] == "yy"
        and re.match(
            r"token\s*=\s*(?:YYSYMBOL_\w+\s*;|YYTRANSLATE\s*\(yychar\)|yychar == YYEMPTY \?)",
            text[m.start() : m.start() + 100],
        )
    ):
        return "parser symbol"


def _function_or_assertion(m, path, text):
    if path.suffix in {".js", ".cjs", ".mjs"} and re.match(
        r'Cookie(?:\s*=\s*function\s+\w+\(|: Passing "options\.)', text[m.start() : m.end() + 100]
    ):
        return "JavaScript function"
    if path.suffix == ".py" and re.search(r"""["']:\s*\n\s*assert$""", m[0]):
        return "Python assertion"


def _scan_legacy(emit, expressions, legacy, lines, path, secret, text):
    # Keep older signatures and multiline assignments that lack a safe explanation.
    for m in secret.finditer(text):
        if STRONG.match(m[0]) or KEY.match(m[0]):
            continue
        if m.start() not in legacy:
            line_no = text.count("\n", 0, m.start()) + 1
            reason = _legacy_context(expressions, line_no, lines, m, path, text)
            if reason:
                emit(CONTEXT, reason, line_no)
                continue
            emit("Credential risk", "unresolved credential match", line_no)
            break


def _next_fence(fence, line, path):
    if path.suffix in DOCS or path.name == "metadata":
        if line.strip().startswith("```"):
            fence = None if fence else line.strip()[3:].lower()
    return fence


def _scan_identifiers(emit, fields, i, line, path, person, previous):
    for m in person.finditer(line):
        category, reason = personal(path, line, m, fields, previous)
        emit(category, reason, i)
    if STRONG.search(line) or KEY.search(line) or BEARER.search(line):
        emit("Credential risk", "credential or key signature", i)


def _sensitive_path(name, path, raw):
    if any(re.search(r"id_rsa|\.env(?:\.|$)", part) for part in path.parts[:-1]):
        return "Private file"
    if (
        ".env." in name
        and not name.startswith(".env.")
        and path.suffix in SOURCE
        and not name.startswith("id_rsa")
    ):
        return None
    return _private_name(name, path, raw)


def _toml_author_table(text):
    tree = tomllib.loads(text)
    data = tree.get("project", tree.get("package", {}))
    if not data and isinstance(tree.get("workspace"), dict):
        data = tree["workspace"].get("package", {})

    return data


def _assignment_context(enums, expressions, fence, i, line, m, offset, path, syntax, text, token):
    reason = (
        _declaration_context(fence, line, m, offset, path, text)
        or _expression_context(enums, fence, i, line, m, path)
        or _value_context(expressions, i, line, m, path, syntax, token)
    )

    return reason


def _legacy_context(expressions, line_no, lines, m, path, text):
    reason = (
        _annotation_or_cookie(line_no, lines, m, path)
        or _parser_symbol(m, path, text)
        or _python_signature(expressions, line_no, lines, m, path, text)
        or _function_or_assertion(m, path, text)
    )

    return reason


def _address_syntax(before, domain, line, match, path, previous):
    result = (
        _versions(before, domain, line, match)
        or _git_remote(before, line, match)
        or _asset_reference(before, domain, line, path)
        or _example_address(before, domain, line, path)
        or _module_author(line, path, previous)
    )

    return result


def _contact_role(address, before, domain, fields, line, path, previous, stem):
    return (
        _package_contact(address, fields, line, path)
        or _maintainer(before, line, path)
        or _attribution(before, line, stem)
        or _issue_contact(line, path)
        or _project_contact(before, line, previous, stem)
        or _aliases(domain, path)
    )


def _enum_lines(tree):
    enums = {
        stmt.lineno
        for cls in ast.walk(tree)
        if isinstance(cls, ast.ClassDef) and any(isinstance(b, ast.Name) and b.id == "Enum" for b in cls.bases)
        for stmt in cls.body
        if isinstance(stmt, ast.Assign)
    }

    return enums


def apply_reviews(data, reviews):
    """Annotate exact matches in a static report, preserving original evidence."""
    if not isinstance(reviews, dict):
        raise ValueError("Expected a JSON object keyed by finding ID")
    for item in data["findings"]:
        record = reviews.get(item["id"])
        if not isinstance(record, dict) or item["category"] not in {"Credential risk", "Personal data"}:
            continue
        reason = record.get("reason")
        if not isinstance(reason, str) or not reason.strip():
            continue
        if record.get("sha256") != data["files"][item["path"]]["sha256"]:
            continue
        item.update(original_category=item["category"], original_reason=item["reason_code"],
                    category=CONTEXT, priority="context", reason_code="reviewed false positive",
                    review_reason=reason)
