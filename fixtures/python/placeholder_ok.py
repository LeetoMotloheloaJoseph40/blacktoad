# BT-SQL-007 negative cases.
def matching(cursor, a, b):
    cursor.execute("SELECT * FROM t WHERE a = %s AND b = %s", (a, b))
    cursor.execute("SELECT * FROM t WHERE a = :a AND b = :a", {"a": a})
    cursor.execute("SELECT '?' FROM t WHERE a LIKE '%s%%' AND b = ?", (b,))
    cursor.executemany("INSERT INTO t VALUES (?, ?)", [(1, 2), (3, 4)])
