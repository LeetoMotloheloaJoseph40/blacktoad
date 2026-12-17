# BT-SQL-005 positive case for Python, and a legitimate executescript.
def danger(cursor):
    cursor.execute("SELECT * FROM users WHERE id = 1; DROP TABLE users")


def setup(cursor):
    cursor.executescript("CREATE TABLE a (x); CREATE TABLE b (y);")
