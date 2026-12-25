# Invites and email

- **Sent by email:** that address is tied to the account. It is shown on the invite page and cannot be changed there; the server takes it
  from the invite, never from the form. It counts as confirmed only when a second mail
  to it has been answered, sent when the account is made: an invite can be passed on, and the address would then be somebody else's.
- **Only a link:** the page has an optional email field, with the reason: so the owner can contact them more easily. Leaving it empty is fine.
- A typed address is **not confirmed**. The owner sees it, marked so. Until a mail to it has been answered with its link, it is not used to
  sign in or to reset a password: a typing mistake would otherwise give a stranger the account.
- Without a confirmed address, a forgotten password is solved by the owner, who makes a link for a new one.
- An address already in use gives the visitor no hint.
- A link for several people never carries an address.

The invite and the person's page have a row for each app in `gives`, with what can be given there. What somebody has already
through another group is not offered: the row says what it comes with. If it had been ticked itself, that stays stored, and counts again
when the other is taken away. `about` is a line under the name.

Where the configuration asks for two factors, the row has "A password is enough". It eases what is ticked in that row, for this person only.
It does not reach what comes with a tick, nor an app that another of their groups opens with two factors: the row says so then.

With `porter jellyfin`, an invite can also name an account Jellyfin already has. Such an invite is for one person. The account is linked when
the person has made theirs, not before: see JELLYFIN.md.
