ALTER TABLE monitors ADD COLUMN public_key TEXT;
ALTER TABLE monitors ADD COLUMN public_label TEXT NOT NULL DEFAULT '';
CREATE UNIQUE INDEX monitors_public_key ON monitors(public_key) WHERE public_key IS NOT NULL;
