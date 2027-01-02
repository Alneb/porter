# Apps that cannot open the sign-in page

In this order; the first that an app can do is the one to use:

1. **It signs in through a browser itself** (OpenID): the normal sign-in, second factor included.
2. **It sends a name and password, or a header of its own**: an app token (`lk_…`), made on the pages after a second factor, limited to sites,
   a path, reading only, home only, and a last day. The person's own password is never typed into the app.
3. **It has only its own login screen:** Jellyfin's apps, through [the gate](JELLYFIN.md). For other apps there is nothing yet, nor for those that
   take only a server's address.

Not done: opening a site for an address (IP) for some hours after signing in from it. On mobile networks many strangers share one.

## Ways to send an app token
The page that shows a new token has these with examples filled in, and the list of tokens has them without the token. Nothing else is taken, `Bearer` neither.

| Way | What to give the app | For |
|---|---|---|
| Header | `X-Latchkey-Token: lk_…` | scripts, and apps with a field for headers; an `Authorization` header of the app's own still reaches the site |
| Name and password (HTTP Basic) | name `token`, password `lk_…` | apps with those fields for the server; not together with an `Authorization` header of the app's own |
| Address | `https://token:lk_…@files.example.org/` | programs that only take an address; it ends up in histories and logs |

The last two only for tokens with "As a password" ticked. An app that sends the password only after being asked for it (a 401 with
`WWW-Authenticate`) gets the sign-in page with the nginx of [CONFIG.md](CONFIG.md), which never asks. nginx has to know the header too, and only sites
with its `@token` part take tokens. `X-Porter-Token` is read as well, where nginx looks for it.
The examples come from `ways` in `crates/web/src/tokens.rs`, and a test sends each of them to the check.

## When a token ends
Its person gets a mail a week before and another the day before, at every confirmed address, one mail for all their tokens that end that week. Not
for the week when it was made for two weeks or less. Porter looks every hour; without `mail` in the configuration, or a confirmed address, there is
only the list, where the last day turns red. The mail is in the language of the pages they saw last, English if they have not been there since
version 6 of the database.

"Renew" in the list gives the same token more days, counted from that day, so nothing changes in the app. It asks for what making one asks for. An
ended token opens nothing, but stays in the list and can be renewed for 30 days; then it is deleted. A revoked one is gone at once.

## Apps with screens of their own for signing in
Some apps have their own screens and make the calls of Authelia's web page. Porter answers the same ones (`api.rs`, as in 4.39.28):
`/api/state`, `configuration`, `user/info`, `firstfactor`, `firstfactor/passkey`, `secondfactor/webauthn`, `secondfactor/totp`, `logout`.
One client then serves both. Such an app sees the password, so this is for apps you wrote or trust; others should use OpenID.
- It finds porter by where a site sends it, and takes what stands before `?` as the address: sites send to `/?rd=`, never to `/signin?rd=`.
- Same limits, log, warnings and rules as the pages. Not answered: changing passwords, registering keys, Duo, `secondfactor/password`
  (a passkey counts as both here, so nobody needs it).
- It keeps the site cookie, which opens every site its person can open, as a browser's does.
