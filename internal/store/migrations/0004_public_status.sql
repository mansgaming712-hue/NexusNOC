ALTER TABLE monitors ADD COLUMN public_key TEXT;
ALTER TABLE monitors ADD COLUMN public_label TEXT NOT NULL DEFAULT '';
CREATE UNIQUE INDEX monitors_public_key ON monitors(public_key) WHERE public_key IS NOT NULL;

CREATE TRIGGER unpublish_reconfigured_monitor AFTER UPDATE OF target, kind, port, options ON monitors
WHEN OLD.public_key IS NOT NULL AND (OLD.target != NEW.target OR OLD.kind != NEW.kind OR OLD.port != NEW.port OR OLD.options != NEW.options)
BEGIN
  UPDATE monitors SET public_key=NULL, public_label='' WHERE id=NEW.id;
END;
