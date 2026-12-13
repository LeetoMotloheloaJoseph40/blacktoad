# BlackToad rules

Every finding has a rule ID, severity, confidence, file, line, dialect, evidence, explanation, remediation and limitations. A finding is a **suspicious pattern**, not proof that an attacker can exploit it. Confidence says how sure BlackToad is that the pattern is present and risky; it never claims exploitability.

Severity and confidence are independent: a pattern can be serious in principle (severity) while the evidence for it in this file is weak (confidence).

## Implemented (Milestone 3)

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

## Planned
BT-SQL-001, 002, 006, 007, 008, 009 arrive with Python source analysis (Milestone 4).

## Exit codes
| Code | Meaning |
|---|---|
| 0 | Everything analysed, no findings at or above `--fail-on` |
| 1 | Findings at or above `--fail-on` |
| 2 | Invalid input or runtime failure |
| 3 | Capability not implemented (`audit`) |
| 4 | Incomplete analysis; not a clean result |
