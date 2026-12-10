-- PostgreSQL-only: dollar-quoted function body.
CREATE FUNCTION add_one(x integer) RETURNS integer AS $$
BEGIN
  RETURN x + 1;
END;
$$ LANGUAGE plpgsql;
