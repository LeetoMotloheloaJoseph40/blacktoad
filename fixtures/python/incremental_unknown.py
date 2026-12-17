# BT-SQL-009 positive case: query assembled in a loop from helper results.
def search(cursor, conditions):
    query = "SELECT * FROM users WHERE 1 = 1"
    for c in conditions:
        query += " AND " + render(c)
    cursor.execute(query)
