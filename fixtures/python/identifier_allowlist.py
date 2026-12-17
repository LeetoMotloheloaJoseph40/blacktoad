# BT-SQL-006 negative cases: allowlisted and mapped identifiers.
ALLOWED = ("name", "created_at")
COLUMNS = {"name": "name", "date": "created_at"}


def listing(cursor, column):
    if column not in ALLOWED:
        raise ValueError(column)
    cursor.execute(f"SELECT id FROM users ORDER BY {column}")


def mapped(cursor, key):
    cursor.execute(f"SELECT id FROM users ORDER BY {COLUMNS[key]}")
