-- Last accepted TOTP time step per user, so a code cannot be replayed.
ALTER TABLE users ADD COLUMN totp_last_step INTEGER NOT NULL DEFAULT 0;
