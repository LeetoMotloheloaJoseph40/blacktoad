import pytest
from conftest import exprs, one, sites


# ---------------------------------------------------------------- recognition

def test_literal_with_bound_parameters_is_safe():
    s = one('cur.execute("SELECT * FROM users WHERE id = %s", (uid,))')
    assert s["query"]["literal"] == "SELECT * FROM users WHERE id = %s"
    assert exprs(s) == []
    assert s["params"] == {"present": True, "kind": "tuple", "count": 1, "keys": None}


def test_fstring_is_detected_with_value_context():
    s = one('''
        def find(cursor, name):
            cursor.execute(f"SELECT * FROM users WHERE name = '{name}'")
    ''')
    [p] = exprs(s)
    assert p["op"] == "fstring" and p["source"] == "name"
    assert p["expr_kind"] == "param" and p["context"] == "value"


def test_concatenation_percent_and_format_are_detected():
    for code, op in [
        ('def f(c, n):\n    c.execute("SELECT * FROM t WHERE a = \'" + n + "\'")', "concat"),
        ('def f(c, n):\n    c.execute("SELECT * FROM t WHERE a = \'%s\'" % n)', "percent"),
        ('def f(c, n):\n    c.execute("SELECT * FROM t WHERE a = \'{}\'".format(n))', "format"),
        ('def f(c, n):\n    c.execute("SELECT * FROM t WHERE a = \'{x}\'".format(x=n))', "format"),
    ]:
        s = one(code)
        [p] = exprs(s)
        assert p["op"] == op, code
        assert p["expr_kind"] == "param" and p["context"] == "value", code


def test_percent_with_tuple_and_dict_arguments():
    s = one('def f(c, a, b):\n    c.execute("SELECT %s, %s FROM t" % (a, b))')
    assert [p["source"] for p in exprs(s)] == ["a", "b"]
    s = one('def f(c, a):\n    c.execute("SELECT * FROM t WHERE x = %(x)s" % {"x": a})')
    assert [p["source"] for p in exprs(s)] == ["a"]


def test_execution_methods_are_recognised():
    code = '''
        cur.executemany("INSERT INTO t VALUES (?)", [(1,), (2,)])
        cur.executescript("CREATE TABLE a(x); CREATE TABLE b(y);")
        conn.exec_driver_sql("SELECT 1")
        pd.read_sql("SELECT 1", con)
    '''
    assert [s["method"] for s in sites(code)] == [
        "executemany", "executescript", "exec_driver_sql", "read_sql"]


def test_sqlalchemy_text_is_a_site_and_outer_execute_is_not_duplicated():
    found = sites('def f(conn, n):\n    conn.execute(sa.text(f"SELECT * FROM t WHERE a = \'{n}\'"))')
    assert [s["method"] for s in found] == ["text"]


def test_psycopg2_sql_composition_is_not_reported():
    assert sites('def f(cur, t):\n    cur.execute(sql.SQL("SELECT * FROM {}").format(sql.Identifier(t)))') == []
    assert sites('def f(cur, q):\n    cur.execute(SQL(q))') == []


def test_non_sql_execute_calls_are_ignored():
    assert sites("executor.execute(task)") == []
    assert sites('runner.execute("deploy now")') == []
    assert sites("cur.execute(5)") == []


def test_unknown_receiver_with_sql_text_is_still_a_site():
    assert len(sites('thing.execute("SELECT 1")')) == 1


# ------------------------------------------------------------------ dataflow

def test_variable_is_resolved_to_its_assignment():
    s = one('''
        def f(cur, name):
            query = f"SELECT * FROM users WHERE name = '{name}'"
            cur.execute(query)
    ''')
    assert s["query"]["via"] == "query"
    assert [p["expr_kind"] for p in exprs(s)] == ["param"]


def test_augmented_assignment_marks_incremental():
    s = one('''
        def f(cur, name):
            q = "SELECT * FROM t WHERE 1 = 1"
            if name:
                q += " AND name = '" + name + "'"
            cur.execute(q)
    ''')
    assert s["query"]["incremental"] is True
    [p] = exprs(s)
    assert p["source"] == "name" and p["context"] == "value"


def test_constant_variable_interpolation_is_constant():
    s = one('''
        TABLE = "users"
        def f(cur):
            cur.execute(f"SELECT * FROM {TABLE}")
    ''')
    assert [p["expr_kind"] for p in exprs(s)] == ["constant"]


def test_unresolved_query_from_parameter_or_call():
    s = one("def run(cursor, sql):\n    cursor.execute(sql)")
    assert s["query"]["unresolved"] == "parameter" and s["query"]["parts"] == []
    s = one("def run(cursor):\n    cursor.execute(build())")
    assert s["query"]["unresolved"] == "call"


# ------------------------------------------------------------ classification

@pytest.mark.parametrize("expr, kind", [
    ("int(user_id)", "cast"),
    ("float(user_id)", "cast"),
    ("request.args['id']", "request"),
    ("request.args.get('id')", "request"),
    ("input('id: ')", "request"),
    ("sys.argv[1]", "request"),
    ("COLUMNS[col]", "mapped"),
    ("sql.Identifier(col)", "escaped"),
    ("user_id", "param"),
    ("user_id.strip()", "param"),
    ("something()", "call"),
    ("1 + 2", "other"),
])
def test_expression_kinds(expr, kind):
    code = (
        'COLUMNS = {"a": "col_a"}\n'
        "def f(cur, user_id, col):\n"
        f'    cur.execute(f"SELECT * FROM t WHERE x = {{{expr}}}")\n'
    )
    [p] = exprs(one(code))
    assert p["expr_kind"] == kind


def test_local_cast_variable_is_cast_and_request_variable_is_request():
    s = one('''
        def f(cur):
            uid = int(request.args["id"])
            name = request.args["name"]
            cur.execute(f"SELECT * FROM t WHERE id = {uid} AND n = '{name}'")
    ''')
    assert [p["expr_kind"] for p in exprs(s)] == ["cast", "request"]


# ------------------------------------------------------------------- context

@pytest.mark.parametrize("sql, ctx", [
    ("SELECT * FROM {x}", "identifier"),
    ("SELECT * FROM t ORDER BY {x}", "identifier"),
    ("SELECT * FROM t GROUP BY {x}", "identifier"),
    ("INSERT INTO {x} VALUES (1)", "identifier"),
    ("UPDATE {x} SET a = 1", "identifier"),
    ('SELECT * FROM "{x}"', "identifier"),
    ("SELECT * FROM t WHERE a = '{x}'", "value"),
    ("SELECT * FROM t WHERE a = {x}", "value"),
    ("SELECT * FROM t WHERE a LIKE '%{x}%'", "value"),
    ("SELECT * FROM t LIMIT {x}", "limit"),
    ("SELECT * FROM t WHERE {x}", "clause"),
])
def test_interpolation_context(sql, ctx):
    [p] = exprs(one(f'def f(cur, x):\n    cur.execute(f"""{sql} """)'))
    assert p["context"] == ctx


# -------------------------------------------------------------------- guards

def test_allowlist_check_marks_identifier_guarded():
    s = one('''
        ALLOWED = ("name", "created")
        def f(cur, col):
            if col not in ALLOWED:
                raise ValueError(col)
            cur.execute(f"SELECT * FROM t ORDER BY {col}")
    ''')
    [p] = exprs(s)
    assert p["guarded"] is True and p["context"] == "identifier"


def test_unchecked_identifier_is_not_guarded():
    [p] = exprs(one('def f(cur, col):\n    cur.execute(f"SELECT * FROM t ORDER BY {col}")'))
    assert p["guarded"] is False


def test_isidentifier_check_counts_as_a_guard_only_before_the_call():
    [p] = exprs(one('''
        def f(cur, col):
            assert col.isidentifier()
            cur.execute(f"SELECT * FROM t ORDER BY {col}")
    '''))
    assert p["guarded"] is True
    [p] = exprs(one('''
        def f(cur, col):
            cur.execute(f"SELECT * FROM t ORDER BY {col}")
            assert col.isidentifier()
    '''))
    assert p["guarded"] is False


# ------------------------------------------------------------------- params

def test_parameter_shapes():
    assert one('cur.execute("SELECT ?", [1])')["params"]["kind"] == "list"
    s = one('cur.execute("SELECT :a, :b", {"a": 1, "b": 2})')
    assert s["params"]["kind"] == "dict" and s["params"]["keys"] == ["a", "b"]
    assert one('cur.execute("SELECT ?", args)')["params"]["kind"] == "other"
    assert one('cur.execute("SELECT 1")')["params"]["present"] is False
    s = one('cur.executemany("INSERT INTO t VALUES (?, ?)", [(1, 2), (3, 4)])')
    assert s["params"]["count"] == 2


def test_read_sql_positional_second_argument_is_the_connection_not_params():
    assert one('pd.read_sql("SELECT 1", con)')["params"]["present"] is False
    assert one('pd.read_sql("SELECT ?", con, params=(1,))')["params"]["count"] == 1


# --------------------------------------------------------------- construction

def test_join_template_and_replace_are_recorded():
    s = one('def f(cur, cols):\n    cur.execute("SELECT " + ", ".join(cols) + " FROM t")')
    assert "join" in [p["op"] for p in exprs(s)]
    s = one('def f(cur, t):\n    cur.execute("SELECT * FROM __T__".replace("__T__", t))')
    assert [p["op"] for p in exprs(s)] == ["replace"]


def test_syntax_error_is_raised_for_invalid_python():
    from blacktoad_analysis.analyzer import analyze_source
    with pytest.raises(SyntaxError):
        analyze_source("bad.py", "def f(:\n")


def test_empty_and_comment_only_files_have_no_sites():
    assert sites("") == []
    assert sites("# cur.execute(f'{x}')\n") == []


# ------------------------------------------------- reaching assignments (M4.1)

def test_earlier_tainted_branch_is_not_hidden_by_a_later_constant_assignment():
    s = one('''
        def f(cur, name, flag):
            if flag:
                q = "SELECT * FROM t WHERE a = '" + name + "'"
            else:
                q = "SELECT * FROM t"
            cur.execute(q)
    ''')
    assert s["query"]["alternatives"] is True
    assert s["query"]["literal"] is None
    [p] = exprs(s)
    assert p["source"] == "name" and p["expr_kind"] == "param" and p["context"] == "value"


def test_worst_case_kind_among_assignments_wins():
    s = one('''
        def f(cur, flag):
            if flag:
                v = 5
            else:
                v = request.args["v"]
            cur.execute(f"SELECT * FROM t WHERE a = {v}")
    ''')
    assert [p["expr_kind"] for p in exprs(s)] == ["request"]


def test_all_safe_assignments_stay_safe():
    s = one('''
        def f(cur, flag):
            if flag:
                v = int(a)
            else:
                v = 7
            cur.execute(f"SELECT * FROM t WHERE a = {v}")
    ''')
    assert [p["expr_kind"] in ("cast", "constant") for p in exprs(s)] == [True]


def test_single_assignment_has_no_alternatives():
    s = one('def f(cur):\n    q = "SELECT 1"\n    cur.execute(q)')
    assert s["query"]["alternatives"] is False and s["query"]["literal"] == "SELECT 1"


# ----------------------------------------------------- safe functions (M4.1)

def test_configured_safe_function_is_trusted():
    from blacktoad_analysis.analyzer import analyze_source
    code = 'def f(cur, n):\n    cur.execute(f"SELECT * FROM t WHERE a = \'{clean(n)}\'")\n'
    [p] = exprs(analyze_source("t.py", code)["sites"][0])
    assert p["expr_kind"] == "call"
    [p] = exprs(analyze_source("t.py", code, ["clean"])["sites"][0])
    assert p["expr_kind"] == "escaped"
    [p] = exprs(analyze_source("t.py", code.replace("clean(", "utils.clean("), ["clean"])["sites"][0])
    assert p["expr_kind"] == "escaped"


def test_builtin_safe_constructors():
    for expr in ["UUID(raw)", "uuid.UUID(raw)", "Decimal(raw)", "datetime.strptime(raw, '%Y')"]:
        [p] = exprs(one(f'def f(cur, raw):\n    cur.execute(f"SELECT * FROM t WHERE a = \'{{{expr}}}\'")'))
        assert p["expr_kind"] == "cast", expr


# ---------------------------------------------------- caller summaries (M4.1)

def test_callers_passing_request_data_are_recorded():
    [s, *_] = sites('''
        def lookup(cur, key):
            cur.execute(f"SELECT * FROM t WHERE k = '{key}'")

        def handler(cur):
            lookup(cur, request.args["k"])
    ''')
    [p] = exprs(s)
    assert p["callers"] == {"count": 1, "kinds": ["request"]}


def test_callers_passing_only_constants_are_recorded():
    [s] = sites('''
        def lookup(cur, key):
            cur.execute(f"SELECT * FROM t WHERE k = '{key}'")

        lookup(cur, "a")
        lookup(cur, key="b")
        lookup(cur, int(x))
    ''')
    [p] = exprs(s)
    assert p["callers"]["count"] == 3
    assert p["callers"]["kinds"] == ["cast", "constant"]


def test_method_callers_account_for_self():
    [s] = sites('''
        class Repo:
            def find(self, name):
                self.cur.execute(f"SELECT * FROM t WHERE n = '{name}'")

            def run(self):
                self.find("x")
    ''')
    [p] = exprs(s)
    assert p["callers"] == {"count": 1, "kinds": ["constant"]}


def test_unused_function_has_zero_callers():
    [s] = sites('def lookup(cur, key):\n    cur.execute(f"SELECT * FROM t WHERE k = \'{key}\'")')
    [p] = exprs(s)
    assert p["callers"] == {"count": 0, "kinds": []}
