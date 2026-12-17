# Negative cases: nothing here can carry attacker-controlled SQL.
from psycopg2 import sql

TABLE = "users"


def by_id(cursor, user_id):
    cursor.execute(f"SELECT * FROM {TABLE} WHERE id = {int(user_id)}")


def composed(cursor, table):
    cursor.execute(sql.SQL("SELECT * FROM {}").format(sql.Identifier(table)))


def paged(cursor, limit):
    cursor.execute("SELECT * FROM users LIMIT %s", (limit,))
