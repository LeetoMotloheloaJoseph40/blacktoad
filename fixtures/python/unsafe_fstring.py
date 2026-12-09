# Future BT-SQL-001 positive case: user input interpolated into SQL.
def find_user(cursor, name):
    cursor.execute(f"SELECT * FROM users WHERE name = '{name}'")
