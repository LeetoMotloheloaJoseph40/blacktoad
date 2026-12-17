# BT-SQL-008 positive case: interpolated value of unknown origin.
def report(cursor):
    value = load_setting()
    cursor.execute(f"SELECT * FROM events WHERE kind = '{value}'")
