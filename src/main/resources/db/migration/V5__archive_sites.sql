ALTER TABLE sites ADD COLUMN archived BOOLEAN NOT NULL DEFAULT FALSE;
CREATE INDEX idx_sites_active ON sites(enabled,archived);
