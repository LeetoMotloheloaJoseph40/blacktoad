# BT-SQL-006 positive case: a caller-chosen column name in ORDER BY.
def listing(cursor, sort_column):
    cursor.execute(f"SELECT id, name FROM users ORDER BY {sort_column}")
