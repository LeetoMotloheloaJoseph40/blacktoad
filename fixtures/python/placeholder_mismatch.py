# BT-SQL-007 positive cases.
def two_for_one(cursor, a):
    cursor.execute("SELECT * FROM t WHERE a = %s AND b = %s", (a,))


def named_missing(cursor, a):
    cursor.execute("SELECT * FROM t WHERE a = :a AND b = :b", {"a": a})


def none_passed(cursor):
    cursor.execute("SELECT * FROM t WHERE a = ?")
