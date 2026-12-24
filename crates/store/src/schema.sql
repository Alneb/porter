-- Version 1. Times are Unix seconds. Ids are random and never used again; names may change hands, ids do not.
CREATE TABLE people (
  id        TEXT PRIMARY KEY,
  name      TEXT NOT NULL UNIQUE COLLATE NOCASE,
  email     TEXT COLLATE NOCASE,
  email_ok  INTEGER NOT NULL DEFAULT 0,          -- answered a mail with its link
  password  TEXT,                                -- argon2id; none: only a key gets in
  password_at INTEGER,
  linked_at INTEGER,                             -- chose a password with a link from a mail or the owner
  listed    INTEGER NOT NULL DEFAULT 0,          -- 1: in the configuration, 2: was
  state     TEXT NOT NULL CHECK (state IN ('waiting','active','paused','removed')),
  invite    TEXT,
  created   INTEGER NOT NULL,
  until     INTEGER,
  out_at    INTEGER NOT NULL DEFAULT 0           -- signed out everywhere, last
) STRICT;
CREATE UNIQUE INDEX one_confirmed_email ON people (email) WHERE email_ok = 1;

CREATE TABLE groups (
  person TEXT NOT NULL REFERENCES people ON DELETE CASCADE,
  name   TEXT NOT NULL,
  PRIMARY KEY (person, name)
) STRICT, WITHOUT ROWID;

CREATE TABLE about (                             -- what somebody says about themselves
  person TEXT NOT NULL REFERENCES people ON DELETE CASCADE,
  field  TEXT NOT NULL,
  value  TEXT NOT NULL,
  PRIMARY KEY (person, field)
) STRICT, WITHOUT ROWID;

CREATE TABLE codes (                             -- codes from an app
  person TEXT PRIMARY KEY REFERENCES people ON DELETE CASCADE,
  secret BLOB NOT NULL,                          -- sealed
  last_step INTEGER NOT NULL DEFAULT 0,          -- a code works once
  created INTEGER NOT NULL
) STRICT;

CREATE TABLE keys (                              -- passkeys and security keys
  id      TEXT PRIMARY KEY,                      -- ours, for the pages
  cred_id BLOB NOT NULL UNIQUE,                  -- the key's own name: one account only
  person  TEXT NOT NULL REFERENCES people ON DELETE CASCADE,
  handle  BLOB NOT NULL,                         -- who the key says it is for
  cred    TEXT NOT NULL,                         -- public key and counter
  name    TEXT NOT NULL,
  created INTEGER NOT NULL,
  used    INTEGER
) STRICT;
CREATE INDEX keys_of ON keys (person);

CREATE TABLE switching (                         -- what switching to this account asks for
  person   TEXT PRIMARY KEY REFERENCES people ON DELETE CASCADE,
  ask      TEXT NOT NULL CHECK (ask IN ('nothing','pin','key')),
  pin      TEXT,                                 -- argon2id
  not_home INTEGER NOT NULL                      -- at home it asks for nothing
) STRICT;

CREATE TABLE browsers (
  id      TEXT PRIMARY KEY,
  main    BLOB NOT NULL UNIQUE,                  -- hash of the cookie only porter's address gets
  site    BLOB NOT NULL UNIQUE,                  -- hash of the one all sites get: opens them, no more
  current TEXT,                                  -- the session in use
  created INTEGER NOT NULL
) STRICT;

CREATE TABLE sessions (                          -- one account in one browser
  id      TEXT PRIMARY KEY,
  browser TEXT NOT NULL REFERENCES browsers ON DELETE CASCADE,
  person  TEXT NOT NULL REFERENCES people ON DELETE CASCADE,
  first_at  INTEGER NOT NULL,                    -- proved with a password or key
  second_at INTEGER,                             -- a second factor, in this session
  created INTEGER NOT NULL,
  seen    INTEGER NOT NULL,
  until   INTEGER NOT NULL,                      -- does not move
  idle    INTEGER NOT NULL,                      -- seconds without use that end it
  kept    INTEGER NOT NULL,                      -- also after the browser is closed
  label   TEXT NOT NULL DEFAULT '',
  UNIQUE (browser, person)
) STRICT;
CREATE INDEX sessions_of ON sessions (person);

CREATE TABLE links (                             -- anything sent as a link or shown once
  hash    BLOB PRIMARY KEY,
  purpose TEXT NOT NULL,                         -- part of every lookup
  about   TEXT NOT NULL,                         -- a person's or an invite's id
  data    TEXT NOT NULL DEFAULT '',
  until   INTEGER NOT NULL
) STRICT;

CREATE TABLE invites (
  id      TEXT PRIMARY KEY,
  label   TEXT NOT NULL,
  email   TEXT,                                  -- sent there: belongs to the account
  groups  TEXT NOT NULL,                         -- what it gives, one per line
  places  INTEGER NOT NULL CHECK (places >= 0),  -- left
  ask     INTEGER NOT NULL,                      -- who comes waits for the owner's yes
  person_until INTEGER,                          -- end date of who comes
  by      TEXT NOT NULL,
  created INTEGER NOT NULL,
  until   INTEGER NOT NULL
) STRICT;

CREATE TABLE mail (                              -- to be sent; written with the change it tells of
  id    INTEGER PRIMARY KEY,
  body  BLOB NOT NULL,                           -- sealed: it may hold a link
  tries INTEGER NOT NULL DEFAULT 0,
  next  INTEGER NOT NULL
) STRICT;

CREATE TABLE tokens (                            -- for apps that cannot open the sign-in page
  id        TEXT PRIMARY KEY,                    -- in the token itself, not secret
  hash      BLOB NOT NULL,                       -- of its secret part
  person    TEXT NOT NULL REFERENCES people ON DELETE CASCADE,
  name      TEXT NOT NULL,
  hosts     TEXT NOT NULL,                       -- one per line
  paths     TEXT NOT NULL,                       -- one per line; empty: all
  read_only INTEGER NOT NULL,
  home_only INTEGER NOT NULL,
  basic     INTEGER NOT NULL,                    -- may come as a name and password
  identity  INTEGER NOT NULL,                    -- the app is told whose it is
  created   INTEGER NOT NULL,
  until     INTEGER NOT NULL,
  used      INTEGER
) STRICT;
CREATE INDEX tokens_of ON tokens (person);

CREATE TABLE grants (                            -- one sign-in of one person to one app
  id      TEXT PRIMARY KEY,
  client  TEXT NOT NULL,
  person  TEXT NOT NULL REFERENCES people ON DELETE CASCADE,
  scopes  TEXT NOT NULL,
  nonce   TEXT NOT NULL,
  proved  INTEGER NOT NULL,                      -- when
  both    INTEGER NOT NULL,                      -- with two factors
  created INTEGER NOT NULL,
  until   INTEGER NOT NULL                       -- renewing does not move it
) STRICT;
CREATE INDEX grants_of ON grants (person);

CREATE TABLE grant_codes (
  hash      BLOB PRIMARY KEY,
  grant_id  TEXT NOT NULL REFERENCES grants ON DELETE CASCADE,
  redirect  TEXT NOT NULL,
  challenge TEXT NOT NULL,
  until     INTEGER NOT NULL,
  used      INTEGER NOT NULL DEFAULT 0           -- kept, to notice a second use
) STRICT;
CREATE INDEX grant_codes_of ON grant_codes (grant_id);

CREATE TABLE grant_tokens (
  hash     BLOB PRIMARY KEY,
  grant_id TEXT NOT NULL REFERENCES grants ON DELETE CASCADE,
  kind     TEXT NOT NULL,                        -- access, refresh
  until    INTEGER NOT NULL,
  used_at  INTEGER                               -- a refresh token was used, then
) STRICT;
CREATE INDEX grant_tokens_of ON grant_tokens (grant_id);

CREATE TABLE goodbyes (                          -- signed out everywhere, and apps are still to hear of it
  person TEXT PRIMARY KEY REFERENCES people ON DELETE CASCADE,
  tries  INTEGER NOT NULL DEFAULT 0,
  next   INTEGER NOT NULL DEFAULT 0,
  missed TEXT                                    -- a JSON list: the apps that did not answer; NULL: none was asked yet
) STRICT, WITHOUT ROWID;

CREATE TABLE app_last (                          -- which account this browser last took for an app
  browser TEXT NOT NULL REFERENCES browsers ON DELETE CASCADE,
  client  TEXT NOT NULL,
  person  TEXT NOT NULL REFERENCES people ON DELETE CASCADE,
  PRIMARY KEY (browser, client)
) STRICT;

CREATE TABLE tries (                             -- wrong tries, per address block and per account
  what  TEXT PRIMARY KEY,
  count INTEGER NOT NULL,
  since INTEGER NOT NULL
) STRICT, WITHOUT ROWID;

CREATE TABLE known (                             -- browsers an account has signed in from
  hash   BLOB NOT NULL,
  person TEXT NOT NULL REFERENCES people ON DELETE CASCADE,
  until  INTEGER NOT NULL,
  PRIMARY KEY (hash, person)
) STRICT, WITHOUT ROWID;

CREATE TABLE log (
  id    INTEGER PRIMARY KEY,
  at    INTEGER NOT NULL,
  who   TEXT NOT NULL,
  kind  TEXT NOT NULL,
  what  TEXT NOT NULL,
  place TEXT NOT NULL DEFAULT '',
  ring  INTEGER NOT NULL DEFAULT 0,              -- needs the owner
  told  INTEGER NOT NULL DEFAULT 0               -- 1: the monitor; 2: the owner too
) STRICT;
CREATE INDEX log_untold ON log (id) WHERE told = 0;
CREATE INDEX log_unrung ON log (id) WHERE ring AND told = 1;
CREATE INDEX log_at ON log (at);
