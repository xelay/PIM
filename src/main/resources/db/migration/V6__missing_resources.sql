-- Keep the last observed contents and SHA-256 available while a resource is absent.
ALTER TABLE resources ADD COLUMN missing BOOLEAN NOT NULL DEFAULT FALSE;
CREATE INDEX idx_events_resource_id ON events(resource_id, id DESC);
