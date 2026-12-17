# BT-SQL-001 positive case, high confidence: request data via a local variable.
def handler(cursor):
    uid = request.args["id"]
    cursor.execute(f"SELECT * FROM orders WHERE user_id = {uid}")
