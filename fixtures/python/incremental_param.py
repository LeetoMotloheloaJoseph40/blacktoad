# BT-SQL-002 positive case found through a local variable and +=.
def search(cursor, name):
    query = "SELECT * FROM users WHERE 1 = 1"
    if name:
        query += " AND name = '" + name + "'"
    cursor.execute(query)
