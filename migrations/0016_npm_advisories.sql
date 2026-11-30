INSERT INTO advisory_sources(name) VALUES ('osv-npm') ON CONFLICT (name) DO NOTHING;
