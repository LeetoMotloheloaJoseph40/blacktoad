# BT-SQL-001 positive cases: str.format and % formatting.
def by_email(cursor, email):
    cursor.execute("SELECT * FROM users WHERE email = '{}'".format(email))


def by_city(cursor, city):
    cursor.execute("SELECT * FROM users WHERE city = '%s'" % city)
