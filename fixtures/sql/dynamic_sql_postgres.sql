-- BT-SQL-003 positive case: dynamic SQL inside a PL/pgSQL function body.
CREATE FUNCTION purge(t text) RETURNS void AS $$
BEGIN
  EXECUTE format('DELETE FROM %I', t);
END;
$$ LANGUAGE plpgsql;
