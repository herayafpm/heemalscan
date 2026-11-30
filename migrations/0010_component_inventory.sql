ALTER TABLE component_snapshots
    ADD COLUMN target_version integer CHECK (target_version > 0),
    ADD COLUMN received_at timestamptz NOT NULL DEFAULT now(),
    ADD COLUMN issues text[] NOT NULL DEFAULT '{}',
    ADD COLUMN request_hash bytea CHECK (request_hash IS NULL OR octet_length(request_hash) = 32);

ALTER TABLE components DROP CONSTRAINT components_evidence_source_check;
ALTER TABLE components ADD CHECK (evidence_source IN ('declared','installed','running','host_runtime'));
CREATE INDEX component_inventory_page ON components(snapshot_id,ecosystem,package_name,version,evidence_source,evidence_location,id);
