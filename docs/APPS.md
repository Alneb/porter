# Apps that cannot open the sign-in page

In this order; the first that an app can do is the one to use:

1. **It signs in through a browser itself** (OpenID): the normal sign-in, second factor included.
2. **It sends a name and password, or a header of its own**: an app token (`lk_…`), made on the pages after a second factor, limited to sites,
   a path, reading only, home only, and a last day. The person's own password is never typed into the app.
3. **It has only its own login screen:** Jellyfin's apps, through [the gate](JELLYFIN.md). For other apps there is nothing yet, nor for those that
   take only a server's address.

Not done: opening a site for an address (IP) for some hours after signing in from it. On mobile networks many strangers share one.

## Apps with screens of their own for signing in
Some apps have their own screens and make the calls of Authelia's web page. Porter answers the same ones (`api.rs`, as in 4.39.28):
`/api/state`, `configuration`, `user/info`, `firstfactor`, `firstfactor/passkey`, `secondfactor/webauthn`, `secondfactor/totp`, `logout`.
One client then serves both. Such an app sees the password, so this is for apps you wrote or trust; others should use OpenID.
- It finds porter by where a site sends it, and takes what stands before `?` as the address: sites send to `/?rd=`, never to `/signin?rd=`.
- Same limits, log, warnings and rules as the pages. Not answered: changing passwords, registering keys, Duo, `secondfactor/password`
  (a passkey counts as both here, so nobody needs it).
- It keeps the site cookie, which opens every site its person can open, as a browser's does.
