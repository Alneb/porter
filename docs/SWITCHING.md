# Switching account

Per account, **ask for** nothing, a PIN or a key, and a tick **not on the home network**, with which
switching at home asks for nothing.

- Home is what the server's configuration calls the trusted network, from the address nginx saw. The router's own address stands for everybody
  behind it and is never home. If the place is unclear, it is not home.
- It is looked at when switching, not when the account was added.
- Changing this asks for a fresh proof first, even at home: a key or code from who has one, the password otherwise.
- **Set in the server's configuration**: `switching.always_key`, accounts that always ask for a key, at home too, whatever
  their own page says. `["admin"]` unless changed; empty makes admin like the others. Their page shows the choice as fixed, and why.
  `switching.remember`: seconds after a key or code in which they ask for nothing, in that browser only. 0, every time, unless changed.
  Switching does not make it last longer. Changing something important still asks again.
- Switching never raises what an account has proved. PIN tries are counted per account. A parked session keeps its own end, and ends with a
  pause or a new password.

# Which account an app gets

Not whichever account happens to be in use. Porter **asks**:

- An app that signs in through porter gets a page with the accounts of this browser, the one used last for that app first. A click goes on
  with it, after its PIN or key if it asks for one, and after a second factor if the app wants it.
- Accounts that may not open the app are shown but cannot be picked. "Use another account" leads to signing in and back.
- With only one account in the browser there is nothing to choose, so it goes straight on.
- Picking an account for an app does not change the one in use elsewhere.
- The answer is a protected form post, and the code for the app is bound to the account shown on it, never to "whoever is current".
- `prompt=select_account` always shows the page, `login` signs in again, `none` never shows anything: it renews the account the app already
  has, or fails. `login_hint` and `id_token_hint` only put an account first.
