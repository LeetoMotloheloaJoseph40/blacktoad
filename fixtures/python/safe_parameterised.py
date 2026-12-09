# Future negative case: bound parameter.
def find_user(cursor, name):
    cursor.execute("SELECT * FROM users WHERE name = %s", (name,))
