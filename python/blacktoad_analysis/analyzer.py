"""Extract SQL execution sites from Python source.

Everything here is static: the source is parsed with ``ast.parse`` and walked.
Nothing is imported, executed or evaluated.

For every call that looks like it executes SQL (``cursor.execute(...)`` and
friends) the analyser reports:

* the query as a list of *parts*: literal text, and interpolated expressions
  with the way they were spliced in (f-string, ``.format``, ``%``, ``+``...);
* what each interpolated expression looks like (a constant, a cast to a
  number, a function parameter, something request-like, ...);
* where in the SQL each expression lands (a value, an identifier, ...);
* whether the call passes bound parameters.

Dataflow is deliberately basic: assignments to a plain name inside the same
function (or module) are followed, the last plain assignment wins, and ``+=``
appends. Values passed between functions are not tracked.
"""

import ast
import re
import string

SQL_METHODS = {
    "execute", "executemany", "executescript", "exec_driver_sql", "raw",
    "read_sql", "read_sql_query",
}
# Methods whose second positional argument is the parameter sequence.
POSITIONAL_PARAMS = {"execute", "executemany", "exec_driver_sql", "raw"}
PARAM_KEYWORDS = {"parameters", "params", "vars", "args", "values"}
QUERY_KEYWORDS = ("sql", "query", "statement", "operation", "stmt", "qry")
UNAMBIGUOUS = {"executescript", "exec_driver_sql", "read_sql", "read_sql_query"}

DB_RECEIVER = re.compile(
    r"(^|_)(cur|cursor|conn|connection|con|cnx|db|dbh|database|session|engine|sql|objects)$|^c$",
    re.I,
)
SQL_START = re.compile(
    r"\s*\(?\s*(select|insert|update|delete|with|create|drop|alter|truncate|replace|merge|"
    r"pragma|begin|commit|rollback|explain|show|call|exec|execute|set|grant|revoke|vacuum|"
    r"analyze|attach|detach|values|use|copy|lock|savepoint|release|declare)\b",
    re.I,
)

REQUEST_ROOTS = {"request", "req"}
REQUEST_FUNCS = {"input", "raw_input"}
CAST_FUNCS = {"int", "float", "bool", "len", "ord", "round", "abs"}
ESCAPE_NAMES = {
    "Identifier", "Literal", "Placeholder", "quote_ident", "quote_literal", "quote_identifier",
}
PRESERVING_METHODS = {
    "strip", "lstrip", "rstrip", "lower", "upper", "title", "capitalize", "replace",
    "encode", "decode", "casefold", "format",
}
# Constructors that only accept well-formed values of a fixed shape.
SAFE_CALLS = {"UUID", "Decimal", "Fraction", "fromisoformat", "strptime"}
# Higher means riskier; used to pick the worst case among several assignments.
RISK = {"request": 5, "param": 4}
SAFE_KINDS = {"constant", "cast", "mapped", "escaped"}
MAX_DEPTH = 4
MAX_SOURCE_CHARS = 80
MAX_ALTERNATIVES = 4

_IDENT_BEFORE = re.compile(
    r"(\bfrom|\bjoin|\binto|\bupdate|\btable|\border\s+by|\bgroup\s+by|\bselect|\bas|"
    r"\bdistinct|\bdesc|\basc|\.)\s*$",
    re.I,
)
_LIMIT_BEFORE = re.compile(r"\b(limit|offset|top|fetch\s+first)\s*$", re.I)
_CLAUSE_BEFORE = re.compile(r"\b(where|and|or|having|on|when)\s*$", re.I)
_PERCENT = re.compile(
    r"%(?:\((\w+)\))?[-#0 +]*(?:\d+|\*)?(?:\.(?:\d+|\*))?[hlL]?([a-zA-Z%])"
)


class Scope:
    """Names bound in one function, class or module body."""

    def __init__(self, node, parent):
        self.node = node
        self.parent = parent
        self.params = set()
        self.assigns = {}  # name -> [(lineno, kind, value_node)]

    def add(self, name, lineno, kind, value):
        self.assigns.setdefault(name, []).append((lineno, kind, value))


def _text(value):
    return {"kind": "text", "value": value}


def _dotted(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _dotted(node.value)
        return (base + "." if base else "") + node.attr
    if isinstance(node, ast.Call):
        base = _dotted(node.func)
        return (base + "()") if base else "()"
    return ""


def _root_name(node):
    while True:
        if isinstance(node, ast.Attribute):
            node = node.value
        elif isinstance(node, ast.Subscript):
            node = node.value
        elif isinstance(node, ast.Call):
            node = node.func
        else:
            break
    return node.id if isinstance(node, ast.Name) else None


def _slice_value(node):
    s = node.slice
    index = getattr(ast, "Index", None)
    if index is not None and isinstance(s, index):  # Python 3.8
        return s.value
    return s


def _is_constant_container(node):
    if isinstance(node, ast.Constant):
        return True
    if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
        return all(_is_constant_container(e) for e in node.elts)
    if isinstance(node, ast.Dict):
        return all(k is not None and _is_constant_container(k) for k in node.keys) and all(
            _is_constant_container(v) for v in node.values
        )
    return False


class Analyzer:
    def __init__(self, source, tree, safe_functions=()):
        self.source = source
        self.tree = tree
        self.safe_functions = set(safe_functions)
        self.sites = []
        self.calls = []        # every (call node, scope), for in-file caller summaries
        self.site_funcs = []   # enclosing function scope of each site, or None
        self.flags = {"incremental": False, "alternatives": False, "via": None}
        self._child = {}
        self.module_scope = self._build(tree, None)

    # ------------------------------------------------------------------ scopes

    def _build(self, node, parent):
        scope = Scope(node, parent)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            a = node.args
            for arg in list(a.args) + list(getattr(a, "posonlyargs", [])) + list(a.kwonlyargs):
                scope.params.add(arg.arg)
            if a.vararg:
                scope.params.add(a.vararg.arg)
            if a.kwarg:
                scope.params.add(a.kwarg.arg)
        body = node.body if isinstance(node.body, list) else []
        self._collect(scope, body)
        return scope

    def _bind(self, scope, target, lineno, kind, value):
        if isinstance(target, ast.Name):
            scope.add(target.id, lineno, kind, value)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for elt in target.elts:
                self._bind(scope, elt, lineno, "other", None)
        elif isinstance(target, ast.Starred):
            self._bind(scope, target.value, lineno, "other", None)

    def _collect(self, scope, stmts):
        for stmt in stmts:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                scope.add(stmt.name, stmt.lineno, "other", None)
                self._child[stmt] = self._build(stmt, scope)
            elif isinstance(stmt, ast.ClassDef):
                scope.add(stmt.name, stmt.lineno, "other", None)
                self._child[stmt] = self._build(stmt, scope)
            elif isinstance(stmt, ast.Assign):
                for t in stmt.targets:
                    self._bind(scope, t, stmt.lineno, "assign", stmt.value)
            elif isinstance(stmt, ast.AnnAssign):
                if stmt.value is not None:
                    self._bind(scope, stmt.target, stmt.lineno, "assign", stmt.value)
            elif isinstance(stmt, ast.AugAssign):
                kind = "aug" if isinstance(stmt.op, ast.Add) else "other"
                self._bind(scope, stmt.target, stmt.lineno, kind, stmt.value)
            elif isinstance(stmt, (ast.For, ast.AsyncFor)):
                self._bind(scope, stmt.target, stmt.lineno, "other", None)
            elif isinstance(stmt, (ast.With, ast.AsyncWith)):
                for item in stmt.items:
                    if item.optional_vars is not None:
                        self._bind(scope, item.optional_vars, stmt.lineno, "other", None)
            elif isinstance(stmt, (ast.Import, ast.ImportFrom)):
                for alias in stmt.names:
                    scope.add((alias.asname or alias.name).split(".")[0], stmt.lineno, "other", None)
            for field in ("body", "orelse", "finalbody"):
                inner = getattr(stmt, field, None)
                if isinstance(inner, list) and not isinstance(
                    stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
                ):
                    self._collect(scope, inner)
            for handler in getattr(stmt, "handlers", []) or []:
                self._collect(scope, handler.body)
            for case in getattr(stmt, "cases", []) or []:
                self._collect(scope, case.body)

    def scope_of(self, node, parent):
        if node in self._child:
            return self._child[node]
        if isinstance(node, ast.Lambda):
            return self._build(node, parent)
        return parent

    # ------------------------------------------------------------- name lookup

    def resolve(self, name, scope, line):
        """Return ("param", owner) or ("assigns", entries, owner) or None."""
        s = scope
        while s is not None:
            if name in s.params:
                return ("param", s)
            entries = s.assigns.get(name)
            if entries:
                if s is scope and line is not None:
                    entries = [e for e in entries if e[0] < line]
                if entries:
                    return ("assigns", sorted(entries, key=lambda e: e[0]), s)
            s = s.parent
        return None

    def _alternatives(self, entries, base):
        """Other plain assignments that may reach the call (if/else branches)."""
        others = [e for e in entries if e[1] == "assign" and e is not base]
        return others[-MAX_ALTERNATIVES:]

    def _base_and_augs(self, entries):
        base_idx = None
        for i, e in enumerate(entries):
            if e[1] == "assign":
                base_idx = i
        if base_idx is None:
            return None, None
        tail = entries[base_idx + 1:]
        if any(e[1] == "other" for e in tail):
            return None, None
        return entries[base_idx], [e for e in tail if e[1] == "aug"]

    # ---------------------------------------------------------- classification

    def show(self, node):
        try:
            text = ast.unparse(node)
        except Exception:
            text = ast.get_source_segment(self.source, node) or "<expression>"
        text = " ".join(text.split())
        return text if len(text) <= MAX_SOURCE_CHARS else text[: MAX_SOURCE_CHARS - 1] + "\u2026"

    def classify(self, node, scope, line, depth=0):
        if depth > MAX_DEPTH:
            return "other"
        if isinstance(node, ast.Constant):
            return "constant"
        if isinstance(node, ast.Name):
            return self._classify_name(node.id, scope, line, depth)
        if isinstance(node, ast.Call):
            return self._classify_call(node, scope, line, depth)
        if isinstance(node, (ast.Attribute, ast.Subscript)):
            return self._classify_chain(node, scope, line, depth)
        return "other"

    def _classify_name(self, name, scope, line, depth):
        res = self.resolve(name, scope, line)
        if res is None:
            return "name"
        if res[0] == "param":
            return "attr" if name in ("self", "cls") else "param"
        entries, owner = res[1], res[2]
        base, augs = self._base_and_augs(entries)
        if base is None or augs:
            return "name"
        kinds = [
            self.classify(e[2], owner, e[0], depth + 1)
            for e in [base] + self._alternatives(entries, base)
        ]
        return max(kinds, key=lambda k: RISK.get(k, 3 if k not in SAFE_KINDS else 0))

    def _is_safe_function(self, f):
        name = _dotted(f)
        return bool(name) and (name in self.safe_functions or name.split(".")[-1] in self.safe_functions)

    def _classify_call(self, node, scope, line, depth):
        f = node.func
        if self._is_safe_function(f):
            return "escaped"
        if (isinstance(f, ast.Name) and f.id in SAFE_CALLS) or (
            isinstance(f, ast.Attribute) and f.attr in SAFE_CALLS
        ):
            return "cast"
        if isinstance(f, ast.Name):
            if f.id in CAST_FUNCS and len(node.args) == 1:
                return "cast"
            if f.id in REQUEST_FUNCS:
                return "request"
            if f.id in ESCAPE_NAMES:
                return "escaped"
            if f.id == "str" and len(node.args) == 1:
                return self.classify(node.args[0], scope, line, depth + 1)
        if isinstance(f, ast.Attribute):
            if f.attr in ESCAPE_NAMES:
                return "escaped"
            if f.attr == "get" and self._constant_container(f.value, scope, line):
                return "mapped"
            if _root_name(f) in REQUEST_ROOTS or self._chain_has_request(f):
                return "request"
            if f.attr in PRESERVING_METHODS:
                return self.classify(f.value, scope, line, depth + 1)
        return "call"

    def _chain_has_request(self, node):
        while isinstance(node, (ast.Attribute, ast.Subscript, ast.Call)):
            if isinstance(node, ast.Attribute):
                if node.attr in REQUEST_ROOTS:
                    return True
                node = node.value
            elif isinstance(node, ast.Subscript):
                node = node.value
            else:
                node = node.func
        return isinstance(node, ast.Name) and node.id in REQUEST_ROOTS

    def _classify_chain(self, node, scope, line, depth):
        if isinstance(node, ast.Subscript) and self._constant_container(node.value, scope, line):
            return "mapped"
        if self._chain_has_request(node):
            return "request"
        root = _root_name(node)
        if root == "argv" or (isinstance(node, ast.Attribute) and _dotted(node) == "sys.argv"):
            return "request"
        if isinstance(node, ast.Subscript) and _dotted(node.value) == "sys.argv":
            return "request"
        if root is not None and root not in ("self", "cls"):
            res = self.resolve(root, scope, line)
            if res is not None and res[0] == "param":
                return "param"
            if res is not None:
                inner = self._classify_name(root, scope, line, depth + 1)
                if inner in ("request", "param"):
                    return inner
        return "subscript" if isinstance(node, ast.Subscript) else "attr"

    def _constant_container(self, node, scope, line, depth=0):
        if depth > MAX_DEPTH:
            return False
        if _is_constant_container(node) and not isinstance(node, ast.Constant):
            return True
        if isinstance(node, ast.Name):
            res = self.resolve(node.id, scope, line)
            if res and res[0] == "assigns":
                base, augs = self._base_and_augs(res[1])
                if base is not None and not augs:
                    return self._constant_container(base[2], res[2], base[0], depth + 1)
        return False

    # ------------------------------------------------------------------ guards

    def guarded(self, name, scope, line):
        """Is ``name`` checked against an allowlist or shape test before ``line``?"""
        for node in ast.walk(scope.node):
            if not isinstance(node, (ast.If, ast.Assert, ast.IfExp, ast.While)):
                continue
            if getattr(node, "lineno", line) >= line:
                continue
            if self._is_guard(node.test, name):
                return True
        return False

    def _is_guard(self, test, name):
        for n in ast.walk(test):
            if isinstance(n, ast.Compare) and n.ops and isinstance(n.ops[0], (ast.In, ast.NotIn)):
                if isinstance(n.left, ast.Name) and n.left.id == name:
                    return True
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute):
                if n.func.attr in ("isidentifier", "isalnum", "isalpha", "isdigit", "isnumeric"):
                    if isinstance(n.func.value, ast.Name) and n.func.value.id == name:
                        return True
                if n.func.attr in ("fullmatch", "match"):
                    if any(isinstance(a, ast.Name) and a.id == name for a in n.args):
                        return True
        return False

    # --------------------------------------------------------------- expansion

    def expr_part(self, node, scope, line, op):
        return {
            "kind": "expr",
            "source": self.show(node),
            "expr_kind": self.classify(node, scope, line),
            "op": op,
            "guarded": isinstance(node, ast.Name) and self.guarded(node.id, scope, line),
            "context": "unknown",
        }

    def operand(self, node, scope, line, op, depth):
        parts = self.expand(node, scope, line, depth + 1)
        return parts if parts is not None else [self.expr_part(node, scope, line, op)]

    def expand(self, node, scope, line, depth):
        """Return the parts of a string-building expression, or None."""
        if depth > MAX_DEPTH:
            return None
        if isinstance(node, ast.Constant):
            if isinstance(node.value, str):
                return [_text(node.value)]
            if isinstance(node.value, (int, float)) and not isinstance(node.value, bool):
                return [_text(str(node.value))]
            return None
        if isinstance(node, ast.JoinedStr):
            parts = []
            for v in node.values:
                if isinstance(v, ast.Constant):
                    parts.append(_text(str(v.value)))
                elif isinstance(v, ast.FormattedValue):
                    parts.append(self.expr_part(v.value, scope, line, "fstring"))
            return parts
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            return self.operand(node.left, scope, line, "concat", depth) + self.operand(
                node.right, scope, line, "concat", depth
            )
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
            left = self.expand(node.left, scope, line, depth + 1)
            if left is None or len(left) != 1 or left[0]["kind"] != "text":
                return None
            return self._percent(left[0]["value"], node.right, scope, line, depth)
        if isinstance(node, ast.Call):
            return self._expand_call(node, scope, line, depth)
        if isinstance(node, ast.Name):
            return self._expand_name(node, scope, line, depth)
        return None

    def _expand_name(self, node, scope, line, depth):
        res = self.resolve(node.id, scope, line)
        if res is None or res[0] != "assigns":
            return None
        base, augs = self._base_and_augs(res[1])
        if base is None:
            return None
        parts = self.expand(base[2], res[2], base[0], depth + 1)
        if parts is None:
            return None
        for aug in augs:
            parts = parts + self.operand(aug[2], res[2], aug[0], "concat", depth)
        if augs:
            self.flags["incremental"] = True
        alts = self._alternatives(res[1], base)
        if alts:
            self.flags["alternatives"] = True
            for alt in alts:
                alt_parts = self.expand(alt[2], res[2], alt[0], depth + 1)
                for p in self.finish(alt_parts or []):
                    if p["kind"] == "expr":
                        p["alt"] = True
                        parts.append(p)
        return parts

    def _expand_call(self, node, scope, line, depth):
        f = node.func
        if not isinstance(f, ast.Attribute):
            return None
        receiver = self.expand(f.value, scope, line, depth + 1)
        if f.attr == "format" and receiver is not None and len(receiver) == 1 and receiver[0]["kind"] == "text":
            return self._format(receiver[0]["value"], node, scope, line, depth)
        if f.attr == "join" and isinstance(f.value, ast.Constant) and isinstance(f.value.value, str):
            sep = f.value.value
            arg = node.args[0] if node.args else None
            if isinstance(arg, (ast.List, ast.Tuple)):
                out = []
                for i, elt in enumerate(arg.elts):
                    if i:
                        out.append(_text(sep))
                    out.extend(self.operand(elt, scope, line, "join", depth))
                return out
            if arg is not None:
                return [self.expr_part(arg, scope, line, "join")]
            return None
        if f.attr == "replace" and receiver is not None and len(node.args) == 2:
            return receiver + [self.expr_part(node.args[1], scope, line, "replace")]
        if f.attr in ("substitute", "safe_substitute"):
            tpl = f.value
            if isinstance(tpl, ast.Call) and tpl.args:
                base = self.expand(tpl.args[0], scope, line, depth + 1)
                if base is not None:
                    extra = [self.expr_part(a, scope, line, "template") for a in node.args]
                    extra += [self.expr_part(k.value, scope, line, "template") for k in node.keywords]
                    return base + extra
        return None

    def _format(self, fmt, call, scope, line, depth):
        try:
            pieces = list(string.Formatter().parse(fmt))
        except ValueError:
            return None
        args = list(call.args)
        kwargs = {k.arg: k.value for k in call.keywords if k.arg}
        parts, auto = [], 0
        for literal, field, _spec, _conv in pieces:
            if literal:
                parts.append(_text(literal))
            if field is None:
                continue
            base = re.split(r"[.\[]", field, maxsplit=1)[0]
            node = None
            if base == "":
                if auto < len(args):
                    node = args[auto]
                auto += 1
            elif base.isdigit():
                if int(base) < len(args):
                    node = args[int(base)]
            else:
                node = kwargs.get(base)
            if node is None or isinstance(node, ast.Starred):
                parts.append({
                    "kind": "expr", "source": "{" + field + "}", "expr_kind": "other",
                    "op": "format", "guarded": False, "context": "unknown",
                })
            else:
                parts.extend(self.operand(node, scope, line, "format", depth))
        return parts

    def _percent(self, fmt, right, scope, line, depth):
        positional, named = [], {}
        if isinstance(right, ast.Tuple):
            positional = list(right.elts)
        elif isinstance(right, ast.Dict):
            for k, v in zip(right.keys, right.values):
                if isinstance(k, ast.Constant) and isinstance(k.value, str):
                    named[k.value] = v
        else:
            positional = [right]
        parts, pos, idx = [], 0, 0
        for m in _PERCENT.finditer(fmt):
            if m.start() > pos:
                parts.append(_text(fmt[pos:m.start()]))
            pos = m.end()
            if m.group(2) == "%":
                parts.append(_text("%"))
                continue
            node = None
            if m.group(1):
                node = named.get(m.group(1))
            elif idx < len(positional):
                node = positional[idx]
                idx += 1
            if node is None:
                parts.append({
                    "kind": "expr", "source": m.group(0), "expr_kind": "other",
                    "op": "percent", "guarded": False, "context": "unknown",
                })
            else:
                parts.extend(self.operand(node, scope, line, "percent", depth))
        if pos < len(fmt):
            parts.append(_text(fmt[pos:]))
        return parts

    # ------------------------------------------------------- parts finishing

    @staticmethod
    def finish(parts):
        merged = []
        for p in parts:
            if p["kind"] == "text" and merged and merged[-1]["kind"] == "text":
                merged[-1] = _text(merged[-1]["value"] + p["value"])
            else:
                merged.append(dict(p))
        prefix = ""
        for p in merged:
            if p["kind"] == "text":
                prefix += p["value"]
            elif p.get("alt"):
                continue  # keeps the context it had inside its own assignment
            else:
                p["context"] = context_of(prefix)
                prefix += "\x00"
        return merged

    # ------------------------------------------------------------ call sites

    def exec_info(self, call):
        f = call.func
        if isinstance(f, ast.Attribute):
            receiver = _dotted(f.value)
            if f.attr in SQL_METHODS:
                return f.attr, receiver
            if f.attr == "text" and receiver.split(".")[0] in ("sa", "sqlalchemy"):
                return "text", receiver
        elif isinstance(f, ast.Name) and (f.id in ("read_sql", "read_sql_query", "text")):
            return f.id, ""
        return None

    @staticmethod
    def is_composed(node):
        """psycopg2's ``sql.SQL(...)`` composition API is the safe way to build SQL."""
        while isinstance(node, ast.Call):
            f = node.func
            name = f.id if isinstance(f, ast.Name) else (f.attr if isinstance(f, ast.Attribute) else None)
            if name == "SQL":
                return True
            node = f.value if isinstance(f, ast.Attribute) else None
        return False

    def query_arg(self, call):
        if call.args and not isinstance(call.args[0], ast.Starred):
            return call.args[0]
        for kw in call.keywords:
            if kw.arg in QUERY_KEYWORDS:
                return kw.value
        return None

    def params_of(self, call, method):
        node = None
        if method in POSITIONAL_PARAMS and len(call.args) > 1:
            node = call.args[1]
        for kw in call.keywords:
            if kw.arg in PARAM_KEYWORDS:
                node = kw.value
        info = {"present": node is not None, "kind": "none", "count": None, "keys": None}
        if node is None:
            return info
        if isinstance(node, (ast.Tuple, ast.List)):
            info["kind"] = "tuple" if isinstance(node, ast.Tuple) else "list"
            if not any(isinstance(e, ast.Starred) for e in node.elts):
                info["count"] = len(node.elts)
            if method == "executemany":
                info["kind"] = "list"
                first = node.elts[0] if node.elts else None
                if isinstance(first, (ast.Tuple, ast.List)):
                    info["count"] = len(first.elts)
                else:
                    info["count"] = None
        elif isinstance(node, ast.Dict):
            info["kind"] = "dict"
            if all(isinstance(k, ast.Constant) and isinstance(k.value, str) for k in node.keys):
                info["keys"] = [k.value for k in node.keys]
        else:
            info["kind"] = "other"
        return info

    def visit_call(self, call, scope):
        info = self.exec_info(call)
        if info is None:
            return
        method, receiver = info
        arg = self.query_arg(call)
        if arg is None:
            return
        if isinstance(arg, ast.Call) and self.exec_info(arg) is not None:
            return  # execute(text("...")): the inner call is its own site
        if isinstance(arg, ast.Constant) and not isinstance(arg.value, str):
            return
        if self.is_composed(arg):
            return
        last = re.sub(r"\(\)$", "", receiver.split(".")[-1]) if receiver else ""
        dbish = bool(last and DB_RECEIVER.search(last))
        line = call.lineno

        self.flags = {
            "incremental": False,
            "alternatives": False,
            "via": arg.id if isinstance(arg, ast.Name) else None,
        }
        raw_parts = self.expand(arg, scope, line, 0)
        unresolved = None
        if raw_parts is None:
            if isinstance(arg, ast.Constant):
                return
            if not (dbish or method in UNAMBIGUOUS):
                return
            raw_parts = []
            if isinstance(arg, ast.Name):
                res = self.resolve(arg.id, scope, line)
                unresolved = "parameter" if res and res[0] == "param" else (
                    "call" if res else "unknown")
            elif isinstance(arg, ast.Call):
                unresolved = "call"
            else:
                unresolved = "unknown"
        parts = self.finish(raw_parts)

        literal = None
        if unresolved is None and not self.flags["alternatives"] and all(
            p["kind"] == "text" for p in parts
        ):
            literal = "".join(p["value"] for p in parts)
        if unresolved is None and not (dbish or method in UNAMBIGUOUS):
            first_text = next((p["value"] for p in parts if p["kind"] == "text"), "")
            if not SQL_START.match(first_text):
                return

        func_scope = scope
        while func_scope is not None and not isinstance(
            func_scope.node, (ast.FunctionDef, ast.AsyncFunctionDef)
        ):
            func_scope = func_scope.parent
        self.site_funcs.append(func_scope)
        self.sites.append({
            "line": line,
            "column": call.col_offset + 1,
            "callee": _dotted(call.func),
            "method": method,
            "query": {
                "literal": literal,
                "parts": parts,
                "incremental": self.flags["incremental"],
                "alternatives": self.flags["alternatives"],
                "via": self.flags["via"],
                "unresolved": unresolved,
            },
            "params": self.params_of(call, method),
        })

    # --------------------------------------------------------------- walking

    def run(self):
        self._walk(self.tree, self.module_scope)
        self._attach_callers()
        order = sorted(range(len(self.sites)), key=lambda i: (self.sites[i]["line"], self.sites[i]["column"]))
        return [self.sites[i] for i in order]

    # ------------------------------------------------------ caller summaries

    def _attach_callers(self):
        """For parameters interpolated into a query, record what the callers in
        this file pass. Callers in other files are not visible."""
        cache = {}
        for site, func in zip(self.sites, self.site_funcs):
            if func is None:
                continue
            for part in site["query"]["parts"]:
                if part["kind"] != "expr" or part["expr_kind"] != "param":
                    continue
                name = part["source"]
                if not name.isidentifier() or name not in func.params:
                    continue
                key = (id(func), name)
                if key not in cache:
                    cache[key] = self._callers_of(func, name)
                if cache[key] is not None:
                    part["callers"] = cache[key]

    def _callers_of(self, func, param):
        node = func.node
        fname = node.name
        a = node.args
        order = [x.arg for x in list(getattr(a, "posonlyargs", [])) + list(a.args)]
        is_method = func.parent is not None and isinstance(func.parent.node, ast.ClassDef)
        if param not in order and param not in [x.arg for x in a.kwonlyargs]:
            return None
        index = order.index(param) if param in order else None
        kinds = []
        for call, cscope in self.calls:
            f = call.func
            if isinstance(f, ast.Name) and f.id == fname:
                via_attribute = False
            elif isinstance(f, ast.Attribute) and f.attr == fname:
                via_attribute = True
            else:
                continue
            arg = None
            if index is not None:
                pos = index - (1 if (is_method and via_attribute) else 0)
                if 0 <= pos < len(call.args) and not isinstance(call.args[pos], ast.Starred):
                    arg = call.args[pos]
            for kw in call.keywords:
                if kw.arg == param:
                    arg = kw.value
            if arg is not None:
                kinds.append(self.classify(arg, cscope, call.lineno))
        return {"count": len(kinds), "kinds": sorted(set(kinds))}

    def _walk(self, node, scope):
        for child in ast.iter_child_nodes(node):
            inner = scope
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
                inner = self.scope_of(child, scope)
            if isinstance(child, ast.Call):
                self.calls.append((child, scope))
                self.visit_call(child, scope)
            self._walk(child, inner)


def context_of(prefix):
    """Where in the SQL does an expression land, judging by the text before it?"""
    text = prefix.replace("\x00", "?")
    stripped = text.rstrip()
    if not stripped:
        return "unknown"
    if stripped.count("'") % 2 == 1 and not text.endswith(" "):
        return "value"
    if text.count("'") % 2 == 1:
        return "value"
    if text.count('"') % 2 == 1 or text.count("`") % 2 == 1:
        return "identifier"
    if _IDENT_BEFORE.search(stripped):
        return "identifier"
    if _LIMIT_BEFORE.search(stripped):
        return "limit"
    if _CLAUSE_BEFORE.search(stripped):
        return "clause"
    return "value"


def analyze_source(path, source, safe_functions=()):
    """Parse ``source`` and return ``{"sites": [...]}``. Raises SyntaxError.

    ``safe_functions`` names functions whose result is trusted to be safe to
    interpolate (a user decision, passed in from the configuration file).
    """
    tree = ast.parse(source, filename=path)
    return {"sites": Analyzer(source, tree, safe_functions).run()}
