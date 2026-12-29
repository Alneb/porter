-- Version 4. A code mailed to somebody's confirmed addresses, for what a password alone is not enough for. One per
-- session, and good in that one only.
CREATE TABLE mailed (
  session TEXT PRIMARY KEY REFERENCES sessions ON DELETE CASCADE,
  hash    BLOB,                                  -- of the code; none: used
  until   INTEGER NOT NULL,
  given   INTEGER                                -- when the right code came back
) STRICT;
