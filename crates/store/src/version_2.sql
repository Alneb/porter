-- Version 2. What a group opens asks for both factors where the configuration says so, unless the owner chose
-- otherwise for somebody or for an invite. Never for groups of the configuration.
ALTER TABLE groups ADD COLUMN one_ok INTEGER NOT NULL DEFAULT 0;
-- From the configuration, which alone takes it away. Until now all groups of people without an invite were.
ALTER TABLE groups ADD COLUMN listed INTEGER NOT NULL DEFAULT 0;
UPDATE groups SET listed = 1 WHERE person IN (SELECT id FROM people WHERE invite IS NULL);
ALTER TABLE invites ADD COLUMN one_ok INTEGER NOT NULL DEFAULT 0;

-- The account they had in the helper's app before, by its name there. Chosen by the owner.
ALTER TABLE people ADD COLUMN known_as TEXT;
ALTER TABLE invites ADD COLUMN known_as TEXT;

-- Other addresses of somebody, for links and warnings only: apps never see them.
CREATE TABLE backup_emails (
  person TEXT NOT NULL REFERENCES people ON DELETE CASCADE,
  email  TEXT NOT NULL COLLATE NOCASE,
  ok     INTEGER NOT NULL DEFAULT 0,             -- answered a mail with its link
  PRIMARY KEY (person, email)
) STRICT, WITHOUT ROWID;
CREATE INDEX backup_emails_by ON backup_emails (email) WHERE ok = 1;
