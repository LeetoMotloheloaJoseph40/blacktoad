# The helper is called with request data in this file: high confidence.
def lookup(cursor, key):
    cursor.execute(f"SELECT * FROM settings WHERE k = '{key}'")


def handler(cursor):
    lookup(cursor, request.args["k"])
