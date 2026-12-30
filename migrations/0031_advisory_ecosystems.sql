CREATE OR REPLACE FUNCTION inventory_package_key(eco text, name text) RETURNS text
    LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE AS $$
    SELECT CASE eco WHEN 'PyPI' THEN regexp_replace(lower(name),'[._-]+','-','g')
                    WHEN 'Packagist' THEN lower(name)
                    WHEN 'NuGet' THEN lower(name)
                    ELSE name END
$$;

CREATE OR REPLACE FUNCTION advisory_lookup_keys(affected jsonb) RETURNS TABLE(ecosystem text, package_key text, affected_index integer)
    LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE AS $$
    WITH entries AS (
        SELECT CASE WHEN obj#>>'{package,ecosystem}'='Ubuntu:26.04:LTS' THEN 'Ubuntu:26.04:LTS'
                    ELSE split_part(obj#>>'{package,ecosystem}',':',1) END AS eco,
            obj#>>'{package,name}' AS name,obj#>>'{package,purl}' AS purl,
            ordinality::integer-1 AS idx
        FROM jsonb_array_elements(affected) WITH ORDINALITY a(obj,ordinality)
    )
    SELECT eco,heemalscan.inventory_package_key(eco,name),idx FROM entries
    WHERE eco IN ('Packagist','PyPI','npm','Go','Ubuntu:26.04:LTS','NuGet','crates.io','Maven') AND name<>''
    UNION
    SELECT e.eco,heemalscan.inventory_package_key(e.eco,a.value),e.idx FROM entries e
    CROSS JOIN LATERAL (SELECT CASE eco
        WHEN 'Packagist' THEN substring(purl FROM '^pkg:composer/([A-Za-z0-9._-]+/[A-Za-z0-9._-]+)$')
        WHEN 'PyPI' THEN substring(purl FROM '^pkg:pypi/([A-Za-z0-9._-]+)$')
        WHEN 'NuGet' THEN substring(purl FROM '^pkg:nuget/([A-Za-z0-9._-]+)$')
        WHEN 'crates.io' THEN substring(purl FROM '^pkg:cargo/([A-Za-z0-9_-]+)$')
        WHEN 'Maven' THEN substring(purl FROM '^pkg:maven/([A-Za-z0-9._-]+/[A-Za-z0-9._-]+)$')
        END AS value) a WHERE a.value IS NOT NULL
$$;

INSERT INTO advisory_sources(name) VALUES ('osv-nuget'),('osv-crates'),('osv-maven')
    ON CONFLICT (name) DO NOTHING;
