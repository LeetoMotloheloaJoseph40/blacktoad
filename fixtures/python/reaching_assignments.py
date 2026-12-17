# BT-SQL-002 positive case: the tainted branch is not the last assignment.
def search(cursor, name, flag):
    if flag:
        query = "SELECT * FROM users WHERE name = '" + name + "'"
    else:
        query = "SELECT * FROM users"
    cursor.execute(query)
