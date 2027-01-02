# Security

Taken from reading Authelia 4.39.28, Rauthy, LLDAP and latchkey from source. This page is
what binds; a point is done when a test fails without it. "Nobody can break it" is not claimed: nobody outside has reviewed porter yet.

## Proof
1. A session holds what was proved **in it**: password, code, key. Owning a second factor counts for nothing.
2. A passkey counts as two factors only if the key itself checked the person (user verification required and confirmed); otherwise as one.
3. A rule or app that wants two factors gets them, whatever the account usually does. The owner can ease it per person and group, except for the owner's own group
   and the apps in `always_both`: those ask everybody, also when an app renews its sign-in. A new session id at sign-in and at every added proof.
4. Changing a password, key, code or PIN asks for a fresh proof (minutes), also at home: a key or code from who has one; otherwise
   the password. The first key or code, another email address and a backup one can be set up at home, within a day of choosing the
   password with a link, or after a code mailed to a confirmed address: a stolen password is not enough. The code is good in the session that asked for it,
   once, for 15 minutes. Whoever has no confirmed address may give a first one with only the password,
   and the owner hears of it: a stolen password reaches a second factor that way.
   The owner's pages ask for the key or a code again, unless one was given in the last five minutes, before an invite or a new link for one,
   a removal or deletion, a change of somebody's email, and a link to a new password or past a lost key: a browser left open is not enough. The form goes on by itself after the proof.
5. Being home may open what the configuration says. It is never the administrator's sign-in.

## Guessing
6. Unknown names cost the same work: a real hash of a dummy. No page, mail, time or status tells whether an account exists.
7. Tries are counted before the hash, per address block (IPv6 /64 and /48) and per account, separately. A browser that has signed in to the
   account before has a count of its own, and keys have none: a stranger cannot lock the owner out. Jellyfin's gate counts
   the same way, and apart for a device or address that signed in to the account before; a code made in the browser works all the same.
   A ban by address counts only what no other page can have made a visitor's browser do.
8. App codes are counted per account too, also per day, and each works once (the last used step is stored in the same write).
   So are the codes a YubiKey types (Yubico OTP): checked here with the key's secrets, no server of Yubico's is asked, and one used in an account is
   used up in every account with that key. A false page can pass on either kind of code, though not a passkey.
9. Few password hashes run at once, with a short queue, then 503: many tries must not use up the memory.

## Every change
10. One database transaction per change. Work that has begun does not stop
    when the visitor leaves. Tested by dropping the connection, and by restarting, at each step.
11. Links, codes, challenges and refresh tokens are used up by one conditional update. Opening a link changes nothing; sending the form does.
12. What a link is for is part of looking it up: an address link never sets a password.
13. The log entry is written in the same transaction as what it tells; mails wait in a queue in the database.
    A change made with a session looks again whether that session still exists: one sent before "Sign out everywhere" must not win.
14. People are known by an id that is never reused. Tokens, sessions and app accounts hang from the id, not the name.

## Ending
15. Pausing, removing, a new password, "Sign out everywhere" and the owner's "End all" end sessions, refresh tokens, app tokens and waiting links at once. "Sign out
    everywhere" and "End all others" leave app tokens, and say so. Apps with sessions of their own are told if they can be (`logout`); the page names those that cannot. An access token that an app checks by itself lives five minutes more. At each refresh: person, pause, end date and rule are looked at again.
    An app token is asked about at every request: its owner's groups, `tokens_for` and the rules, as they are then.
    Renewing one takes what making one takes: a second factor in this session, proved lately. Its owner gets a mail about it. What ends or revokes
    tokens deletes them, the ended ones too, so none of those can be renewed.
16. A reset never removes or skips the second factor and never adds a key. Nor do two
    in a row: for a week after one, only the owner can give a link that removes a second factor.

## Requests
17. Every form: `Origin` must be porter's, `Sec-Fetch-Site` same-origin, and a token bound to the session. All sites here share a domain, so
    SameSite alone protects nothing.
    The token's key is made from the sealing key, so an open form outlives a restart.
    The calls for apps (`/api/firstfactor` and its like) have no token: they take only JSON, which a page elsewhere may not send without our
    leave, and refuse any `Origin` or `Sec-Fetch-Site` that is not ours.
18. The visitor's address comes from one header nginx overwrites, on a socket only nginx reaches. Missing, doubled or odd: refused, never home.
19. Return addresses are rebuilt from configured hosts, never copied. App redirect addresses match exactly.
20. Rules see the cleaned path; malformed ones are refused. A rule field that is not understood, or is empty, stops the start.
21. Nobody signed in: no session is stored.
22. Pages: no inline script, strict CSP, no framing, no referrer to others, no caching, small bodies, time limits.

## Apps (OpenID)
23. Code flow only, PKCE wherever the app can, codes for one minute and one use; using one twice ends what it gave.
24. Refresh tokens change at every use; an old one ends the whole family, except within 30 seconds, when it is only refused: two tabs, or a lost answer. A last date that renewing does not move.
25. Codes belong to the account shown on the page (`docs/SWITCHING.md`), and are made only after its last proof.
26. No client registration, no fetching of addresses given by apps, no implicit or password flow.

## What others are told
- An email only once its owner has answered from it: apps find accounts by it. Backup addresses never, and nobody signs in with one.
- Nobody joins under a name that the rules, the configuration or `kept_names` use.
- One cookie opens all sites, so a site that is taken over can put its own in its place: a visitor would then be signed in as somebody else,
  never the other way round.
- The Jellyfin gate gets no cookie of porter's, only a signed pass for its own site that lasts a minute, and hears only of people in the groups the
  configuration names. It does see passwords typed into Jellyfin's apps: taken over, it could collect those.

## Secrets
27. Passwords: argon2id. Session ids, links, tokens: 256 random bits, only hashes stored. Short codes: keyed hash.
28. App-code and YubiKey secrets: encrypted with a key that is neither in the database nor in its backup. The signing key and the mail password are files,
    never in the database; your server keeps them as it keeps that key.
29. Secrets have no `Debug`, and are wiped after use. Cookies, `Authorization` and query strings are never logged.
30. Two cookies, both HttpOnly and Secure. `__Host-porter` reaches only porter's address, and porter's pages act on nothing else. The one all
    sites get opens sites and does no more.

## The program
31. No `unsafe`, no `unwrap` outside tests; what may stop it is a table compiled in, a key of the wrong length and a system without random numbers. A panic fails one request, not the door.
32. The Jellyfin gate is a process of its own and cannot open the database.

## What your server has to do
- nginx overwrites `X-Real-IP`, builds `X-Original-URL` from `$host` and never `$http_host`, is the only one that can reach porter, and takes the cookie `__Secure-porter-site` out before any app.
- nginx leaves the query out of its log for porter's own address: links hold a code there.
- No way through nginx to the `inside` address.
- The seal key apart from the database and its backup; porter without internet except the mail server, on a read-only root.

## Where porter means to differ from Authelia
Every other difference is a bug. Dummy hash instead of a delay; account limit does not lock the owner; app codes
limited per account; new password ends sessions; refresh looks at the person again; no session for strangers; forwarded headers only from nginx.

## What is proved, and how
Not the cryptography: argon2, the ciphers and signatures are established libraries. What is ours around them:
- **Every order** (`crates/people/tests/every_order.rs`): two people and two browsers doing everything they can, in every order up to a depth,
  on the real code and database, against a small model of what should be true. After each step every cookie, session and link ever given out
  is tried. `DEPTH=6` for the long run. It says nothing about longer sequences, or about two changes at once: the database takes one at a time.
- **Every input** (Kani, `cargo kani -p signin`): the pure functions that decide something.
- **For any size** (Verus, to do): the one decision, does this session count, what was proved, open or refuse, kept in plain Rust apart from the
  queries. Verus would take our queries on trust, so it does not replace the first point.
