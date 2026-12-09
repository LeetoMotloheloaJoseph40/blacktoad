-- Suspicious: always-true predicate (future BT-SQL-004 positive case).
SELECT * FROM users WHERE name = 'x' OR 1 = 1;
