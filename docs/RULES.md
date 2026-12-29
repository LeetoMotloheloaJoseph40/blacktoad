# BlackToad rules

Every finding has a rule ID, severity, confidence, file, line, dialect, evidence, explanation, remediation and limitations. A finding is a **suspicious pattern**, not proof that an attacker can exploit it. Confidence says how sure BlackToad is that the pattern is present and risky; it never claims exploitability.

Severity and confidence are independent: a pattern can be serious in principle (severity) while the evidence for it in this file is weak (confidence).

## SQL rules (Milestone 3)

### BT-SQL-003: Dynamic SQL in stored procedures
- **Severity:** medium. **Confidence:** medium when the text is built from concatenation, a variable or a format call; low when only a string literal is executed.
- **Detects:** `EXEC(...)` / `EXECUTE(...)` with a computed string, `sp_executesql`, `EXECUTE IMMEDIATE`, `PREPARE ... FROM`, and in PostgreSQL `EXECUTE 'string'` or `EXECUTE format(...)`, including inside `$$ ... $$` function bodies.
- **Does not flag:** static prepared statements (`PREPARE s AS ...`, `EXECUTE s(1)`), `EXEC procedure_name`, and keywords inside comments or string literals.
- **How:** token scan, because the parser rejects most of these statements.
- **Limits:** it cannot tell whether the dynamic text is attacker-controlled. A file the tokenizer cannot read is not scanned (BT-SQL-010 reports it).

### BT-SQL-004: Tautological SQL predicate
- **Detects:** an always-true operand of `OR` (`OR 1 = 1`, `OR 'a' = 'a'`, `OR TRUE`), in any statement including subqueries (medium, confidence high). A whole `WHERE` that is always true is reported as info with low confidence, because `WHERE 1 = 1` is a common query-builder idiom.
- **Does not flag:** `1 = 1 AND ...`, `a = 1 OR b = 2`, `SELECT 1 = 1`.
- **Limits:** only literal-versus-literal comparisons and `TRUE` are recognised. The reported line is where the statement starts.

### BT-SQL-005: Multiple SQL statements in one execution context
- **Detects:** two or more statements starting on the same line (medium). Confidence is high when a read statement is followed by a data or schema change (`SELECT ...; DROP TABLE ...`), otherwise medium.
- **Does not flag:** one statement per line, which is normal in scripts.
- **Limits:** a payload split across lines is not detected in `.sql` files. The Python form of this rule arrives with Python analysis (Milestone 4).

### BT-SQL-010: Unsupported or unrecognised SQL syntax
- **Detects:** every statement the parser could not read (info, confidence high).
- **Why it exists:** an unreadable statement must never pass as safe. AST rules cannot run on it, and a scan that contains one exits with code 4, never 0.
- **Limits:** SQLParser-rs cannot tell invalid SQL from SQL it does not support, so both are reported the same way.

BT-SQL-004, 005 and 010 also run on SQL written as string literals in Python (see below).

## Python rules (Milestone 4)

These work on calls that execute SQL (`execute`, `executemany`, `executescript`, `exec_driver_sql`, `raw`, `read_sql`, `read_sql_query`, SQLAlchemy `text`). They need Python 3.8+ installed (see the README). The analysis is static. It follows plain local variables: every plain assignment that can reach the call is considered (the last one plus up to four earlier ones, such as both branches of an `if`), the riskiest kind wins, and `+=` appends. Values passed to a function are followed through callers in the same file.

**What is recognised as safe** (never reported): constants, `int()`/`float()`/`len()` casts, `UUID()`, `Decimal()`, `strptime()` and `fromisoformat()`, lookups into constant dictionaries or lists, `psycopg2` `sql.SQL(...)`, `sql.Identifier` and `sql.Literal`, a variable that was checked with `in` / `not in` against a collection, `.isidentifier()` / `.isalnum()` or `re.match` *before* the call, and any function you declare safe in `blacktoad.toml` (see below). Other sanitising is not recognised.

**Callers in the same file:** when a function interpolates one of its own parameters, BlackToad looks at what the callers in that file pass. If any caller passes request-like data, the finding becomes high confidence. If every caller passes constants or numeric casts, it is demoted to information, because the parameter is probably internal. Callers in other files are not visible, so a function that is only called from elsewhere keeps its normal confidence.

### Configuration: `blacktoad.toml`
```toml
[python]
safe_functions = ["clean_identifier", "utils.quote_name"]
```
Declares that the *result* of these functions is safe to put in SQL. This is a trust decision that silences findings: only list functions you have reviewed. A name matches the function's full dotted name or its last segment. The file is read from `--config FILE`, or `blacktoad.toml` in the current directory. Unknown keys and invalid names are errors, so typos are noticed, and the configuration in use is printed on every scan and included in the JSON report. An example is in `examples/blacktoad.toml`.

**What looks untrusted:** parameters of the enclosing function, `request.*`, `input()`, `sys.argv`. Other values of unknown origin are reported with low confidence instead.

### BT-SQL-001: Untrusted-looking string interpolation in SQL execution
- **Severity:** high. **Confidence:** high for request or command-line input, medium for function parameters.
- **Detects:** an untrusted-looking value spliced into the query with an f-string, `str.format()`, `%` formatting, `string.Template` or `str.replace()`.
- **Fix:** pass values as bound parameters.

### BT-SQL-002: SQL string concatenation at execution
- Same as BT-SQL-001 for `+` and `str.join()`, including queries built up with `+=` and executed through a variable.

### BT-SQL-006: Unsafe SQL identifier interpolation
- **Severity:** high. **Detects:** a value used as a table or column name (after `FROM`, `JOIN`, `INTO`, `UPDATE`, `ORDER BY`, `GROUP BY`, inside double quotes) that is not allowlisted or mapped. Names cannot be bound as parameters.
- **Not reported:** an allowlist check on the same variable before the call, a lookup into a constant dictionary, `sql.Identifier`.

### BT-SQL-007: SQL placeholder mismatch
- **Severity:** low, **confidence:** high. **Detects:** a literal query whose placeholders (`?`, `%s`, `%(name)s`, `:name`, `$1`) do not match the inline parameters: wrong count, missing names, positional placeholders with a mapping, or no parameters at all.
- **Not compared:** mixed placeholder styles, and parameters that are not written inline (a variable).

### BT-SQL-008: Potentially unparameterised user-controlled value
- **Severity:** medium, **confidence:** low. **Detects:** an interpolated value whose origin could not be determined (a variable of unknown origin or a call result), when nothing more specific applies.

### BT-SQL-009: Suspicious dynamic SQL construction
- **Detects:** a query assembled in several steps (`+=`, `join()`, `Template`, `replace()`) from non-constant parts of unknown origin (medium); and, as information only, a query whose text is built outside the function so it cannot be checked, when no parameters are bound (info, low confidence).

### SQL rules on Python string literals
A literal query (no interpolation) is parsed and checked like a `.sql` file: BT-SQL-004 for tautologies, BT-SQL-005 when one string holds several statements (`executescript` is exempt), and BT-SQL-010 when the SQL parser cannot read it. A file with an unreadable literal is reported as incomplete.

### Python limits
Values are tracked through callers only within the same file (not across files), the earlier of several assignments are limited to the four most recent, `eval`/`exec` and dynamic attribute access are not followed, and code that only builds the query text without calling an execute method is not seen. Python files with syntax errors for the interpreter in use are skipped and reported, never treated as clean.

## Exit codes
| Code | Meaning |
|---|---|
| 0 | Everything analysed, no findings at or above `--fail-on` |
| 1 | Findings at or above `--fail-on` |
| 2 | Invalid input or runtime failure |
| 3 | Capability not implemented (`audit`) |
| 4 | Incomplete analysis (including Python files when no Python is installed); not a clean result |

## Database rules (Milestone 5)

These come from `blacktoad audit` and describe a live database, not source code. Their findings have no line number (`line` is 0 in JSON). See [DATABASE_SUPPORT.md](DATABASE_SUPPORT.md) for what each engine checks, what is not checked, and how to create a read-only audit account.

| Rule | Default severity | Meaning |
|---|---|---|
| BT-DB-001 | high (low on loopback) | This audit's own connection is not encrypted |
| BT-DB-002 | medium (high for superuser, admin or ALL PRIVILEGES) | The audit account can modify data or administer the server |
| BT-DB-003 | medium (high when TLS is off entirely) | The server does not enforce encrypted connections |
| BT-DB-004 | medium | New passwords use a weak scheme (MD5, `mysql_native_password`) |
| BT-DB-005 | medium (high for accounts with no password) | PUBLIC can write tables or create in a schema; anonymous or password-less accounts |
| BT-DB-006 | high | A SECURITY DEFINER function with no fixed `search_path` |
| BT-DB-007 | medium (low for logging, high for file functions in a SQLite schema) | Risky server or database setting |
| BT-DB-008 | info | Column names that suggest stored secrets (names only; no data is read) |
| BT-DB-009 | medium (high if writable) | A SQLite file readable or writable by every local user |

Dynamic SQL inside stored routines is reported as BT-SQL-003.
