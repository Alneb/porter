-- Version 5. The code a YubiKey types when touched (Yubico OTP), checked here with the key's own secrets.
CREATE TABLE touches (
  person  TEXT NOT NULL REFERENCES people ON DELETE CASCADE,
  public  TEXT NOT NULL,                         -- what its codes begin with
  secret  BLOB NOT NULL,                         -- sealed: private id and AES key
  counter INTEGER NOT NULL,                      -- a code works once, and none older than it
  created INTEGER NOT NULL,
  used    INTEGER,
  PRIMARY KEY (person, public)
) STRICT;
CREATE INDEX touches_of ON touches (public);
