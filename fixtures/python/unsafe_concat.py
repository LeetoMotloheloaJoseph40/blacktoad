# BT-SQL-002 positive case: value concatenated into the query text.
def find_user(cursor, name):
    cursor.execute("SELECT * FROM users WHERE name = '" + name + "'")
