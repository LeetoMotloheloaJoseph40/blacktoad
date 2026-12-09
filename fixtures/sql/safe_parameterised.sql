-- Safe: values are bound by the driver, not interpolated.
SELECT id, email FROM users WHERE id = $1 AND status = $2;
