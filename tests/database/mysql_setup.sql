-- Test fixture for the MySQL audit. Run with the mysql client as an administrator:
--   mysql -u root < tests/database/mysql_setup.sql
-- Creates the database bt_test and the accounts bt_readonly (audit account),
-- bt_admin (broad privileges), bt_nopass (no password) and an unusable anonymous
-- account, so every audit check has something to find.
DROP DATABASE IF EXISTS bt_test;
DROP USER IF EXISTS 'bt_readonly'@'%';
DROP USER IF EXISTS 'bt_admin'@'%';
DROP USER IF EXISTS 'bt_nopass'@'%';
DROP USER IF EXISTS ''@'anonymous.invalid';

CREATE DATABASE bt_test;
CREATE USER 'bt_readonly'@'%' IDENTIFIED BY 'readonly_pw';
CREATE USER 'bt_admin'@'%' IDENTIFIED BY 'admin_pw';
CREATE USER 'bt_nopass'@'%';
CREATE USER ''@'anonymous.invalid';

GRANT SELECT ON bt_test.* TO 'bt_readonly'@'%';
GRANT SHOW_ROUTINE ON *.* TO 'bt_readonly'@'%';
GRANT ALL PRIVILEGES ON *.* TO 'bt_admin'@'%' WITH GRANT OPTION;
GRANT SELECT ON bt_test.* TO 'bt_nopass'@'%';

USE bt_test;
CREATE TABLE users (id INT AUTO_INCREMENT PRIMARY KEY, email VARCHAR(255), password VARCHAR(255), api_token VARCHAR(255));
CREATE TABLE audit_log (id INT AUTO_INCREMENT PRIMARY KEY, message TEXT);

DELIMITER //
CREATE DEFINER = 'bt_admin'@'%' PROCEDURE purge_dynamic(IN tbl VARCHAR(64))
SQL SECURITY DEFINER
BEGIN
  SET @q = CONCAT('DELETE FROM ', tbl);
  PREPARE stmt FROM @q;
  EXECUTE stmt;
  DEALLOCATE PREPARE stmt;
END //
CREATE DEFINER = 'bt_admin'@'%' PROCEDURE plain_proc()
SQL SECURITY DEFINER
BEGIN
  SELECT COUNT(*) FROM users;
END //
DELIMITER ;
