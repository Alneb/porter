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

Each group in `gives` is a tick on the invite and on the person's page. Where the configuration asks for two factors, "A password is
enough" eases that for the ticked groups of this person only, never for what they have from the configuration. `about` is a line under the name.

With `porter jellyfin`, an invite can also name an account Jellyfin already has. Such an invite is for one person. The account is linked when
the person has made theirs, not before: see JELLYFIN.md.
