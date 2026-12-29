# The pages

A tool, not a landing page. Ink on paper, thin rules, 3px corners, one link blue. No
shadows, pills, gradients or uppercase. One stylesheet, `crates/web/src/style.css`; every colour is a `light-dark()` pair.

- One main button per page, in ink. Other actions have a border; small ones are links; ending or removing is red.
- The list of people says who has no confirmed email and who has no second factor: in red beside the name if something of theirs asks for one, as a plain fact otherwise.
- Two places: **My account** (password and keys, devices, app tokens, signing out everywhere, and for guests deleting it) and, for the owner, **People** (waiting, members, guests,
  open invites, what happened lately). Switching account is beside the name in the corner. Guests have no menu, only their account.
- In the list of accounts a click anywhere in a row switches to it, except on "Forget".
- Every other page has the way back above its title.
- Pages for people without an account, or on their way in, ask one thing at a time in a narrow column.
- English and Spanish, from the browser's language, with a switch. Every text exists in both.
- Everything works without JavaScript except passkeys.
- Checked at 360px, 500px and 1200px, light and dark.

`/` is the sign-in page, or My account once signed in.
