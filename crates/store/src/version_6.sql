-- Version 6. People hear by mail that an app token ends soon.
ALTER TABLE tokens ADD COLUMN told INTEGER NOT NULL DEFAULT 0;   -- of its end: 1: the week before; 2: the day before
ALTER TABLE people ADD COLUMN lang TEXT;                         -- of the pages they saw last: for mails nobody asked for
