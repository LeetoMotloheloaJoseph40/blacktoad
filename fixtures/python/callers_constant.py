# Every caller in this file passes a constant: demoted to information.
def lookup(cursor, key):
    cursor.execute(f"SELECT * FROM settings WHERE k = '{key}'")


def startup(cursor):
    lookup(cursor, "theme")
    lookup(cursor, key="locale")
