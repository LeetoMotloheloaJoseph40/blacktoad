-- BT-SQL-003 positive case: statement text built at run time and prepared.
SET @q = CONCAT('SELECT * FROM ', tbl);
PREPARE stmt FROM @q;
EXECUTE stmt;
