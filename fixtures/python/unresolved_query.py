# BT-SQL-009 information case: the SQL text is built by the caller.
def run(cursor, sql):
    cursor.execute(sql)
