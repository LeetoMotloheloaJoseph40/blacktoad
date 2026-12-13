-- Negative case: a static prepared statement is not dynamic SQL.
PREPARE find_user AS SELECT id, email FROM users WHERE id = $1;
EXECUTE find_user(1);
