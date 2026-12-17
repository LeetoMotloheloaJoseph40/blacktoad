# Reported unless "clean" is declared safe in blacktoad.toml.
def search(cursor, name):
    cursor.execute(f"SELECT * FROM users WHERE name = '{clean(name)}'")
