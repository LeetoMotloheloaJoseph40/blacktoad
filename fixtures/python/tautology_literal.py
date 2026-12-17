# BT-SQL-004 positive case inside a Python string.
def everything(cursor):
    cursor.execute("SELECT * FROM users WHERE name = 'x' OR 1 = 1")
