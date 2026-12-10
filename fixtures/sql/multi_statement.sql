-- Stacked statements in one execution context (future BT-SQL-005 positive case).
SELECT * FROM users WHERE id = 1; DROP TABLE users;
