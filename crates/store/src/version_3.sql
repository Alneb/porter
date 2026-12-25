-- Version 3. An invite says for each group whether one factor is enough, as a person's groups do. Of its `groups`,
-- those where it is; also one per line. Until now it was all of them or none.
ALTER TABLE invites ADD COLUMN eased TEXT NOT NULL DEFAULT '';
UPDATE invites SET eased = groups WHERE one_ok = 1;
ALTER TABLE invites DROP COLUMN one_ok;

-- What the configuration says of groups, written anew at every start. `includes`: all the way down, so nobody has to
-- follow it. `gives`: those the pages may give, and the app they are for. `groups` holds only what somebody was given.
CREATE TABLE includes (
  name TEXT NOT NULL,
  has  TEXT NOT NULL,
  PRIMARY KEY (name, has)
) STRICT, WITHOUT ROWID;
CREATE TABLE gives (
  name TEXT PRIMARY KEY,
  app  TEXT
) STRICT, WITHOUT ROWID;

-- Removed people, and what becomes of what they had in the apps ('archive' or 'delete'). `groups`: all they were in, one
-- per line. Nobody who was removed before this version is here.
CREATE TABLE gone (
  person   TEXT PRIMARY KEY REFERENCES people (id),
  how      TEXT NOT NULL CHECK (how IN ('archive', 'delete')),
  at       INTEGER NOT NULL,
  groups   TEXT NOT NULL,
  known_as TEXT
) STRICT, WITHOUT ROWID;
-- The last word of each app's helper, about `how` as it was then: once `gone` says another, the app has it to do again.
CREATE TABLE gone_apps (
  person TEXT NOT NULL REFERENCES gone (person),
  app    TEXT NOT NULL,
  how    TEXT NOT NULL,
  done   INTEGER NOT NULL,
  text   TEXT NOT NULL,
  at     INTEGER NOT NULL,
  PRIMARY KEY (person, app)
) STRICT, WITHOUT ROWID;

-- Every group somebody was ever given, with all it included then: which apps to clean up once they are removed. An app
-- they never had may have an account of the same name that is somebody else's.
CREATE TABLE held (
  person TEXT NOT NULL REFERENCES people (id),
  name   TEXT NOT NULL,
  PRIMARY KEY (person, name)
) STRICT, WITHOUT ROWID;
INSERT INTO held (person, name) SELECT DISTINCT person, name FROM groups;
-- Wherever it is given. What it includes later is added at each start (`groups::hold`).
CREATE TRIGGER groups_held AFTER INSERT ON groups BEGIN
  INSERT INTO held (person, name)
    SELECT NEW.person, all_of.name FROM (
      SELECT NEW.name AS name
      UNION
      SELECT has FROM includes WHERE name = NEW.name AND (NEW.listed OR NEW.name IN (SELECT name FROM gives))
    ) all_of
    WHERE NOT EXISTS (SELECT 1 FROM held h WHERE h.person = NEW.person AND h.name = all_of.name);
END;
