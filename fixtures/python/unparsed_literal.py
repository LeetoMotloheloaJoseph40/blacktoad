# BT-SQL-010 case: a literal the SQL parser cannot read.
def enable(cursor):
    cursor.execute("PRAGMA foreign_keys = ON")
