-- Rowids of deleted checks must never identify a different source of telemetry.
CREATE TABLE object_sequences (kind TEXT PRIMARY KEY, last_id INTEGER NOT NULL);
INSERT INTO object_sequences VALUES
 ('monitors', (SELECT coalesce(max(id),0) FROM monitors)),
 ('mtr_targets', (SELECT coalesce(max(id),0) FROM mtr_targets)),
 ('alert_rules', (SELECT coalesce(max(id),0) FROM alert_rules));
CREATE TRIGGER remember_monitor_id AFTER INSERT ON monitors BEGIN
 UPDATE object_sequences SET last_id=max(last_id, NEW.id) WHERE kind='monitors';
END;
CREATE TRIGGER remember_mtr_id AFTER INSERT ON mtr_targets BEGIN
 UPDATE object_sequences SET last_id=max(last_id, NEW.id) WHERE kind='mtr_targets';
END;
CREATE TRIGGER remember_rule_id AFTER INSERT ON alert_rules BEGIN
 UPDATE object_sequences SET last_id=max(last_id, NEW.id) WHERE kind='alert_rules';
END;

-- Preserve active rules' deduplication across an upgrade. Historical orphan
-- incidents retain their original IDs and history under a separate fingerprint.
UPDATE incidents SET fingerprint='archived:' || id || ':' || fingerprint
 WHERE fingerprint GLOB 'r[0-9]*:m[0-9]*' AND (monitor_id IS NULL OR rule_id IS NULL);
DROP INDEX incidents_open_fp;
CREATE UNIQUE INDEX incidents_open_fp ON incidents(tenant_id,fingerprint) WHERE status != 'resolved';

ALTER TABLE sessions ADD COLUMN mfa_attempts INTEGER NOT NULL DEFAULT 0;
