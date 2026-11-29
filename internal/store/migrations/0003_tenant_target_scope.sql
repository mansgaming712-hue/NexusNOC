-- Optional per-tenant target scope: space-separated CIDRs a tenant's monitors
-- and MTR targets must fall inside, on top of the server-wide policy.
-- Empty means the server-wide policy alone decides.
ALTER TABLE tenants ADD COLUMN target_allow TEXT NOT NULL DEFAULT '';
