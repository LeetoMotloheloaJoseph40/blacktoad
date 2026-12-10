-- Valid in MySQL and SQLite, not PostgreSQL: backtick identifiers and ? placeholders.
SELECT `id`, `email` FROM `users` WHERE `id` = ?;
