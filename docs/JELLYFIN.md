# `porter jellyfin`: a gate in front of Jellyfin

Jellyfin's apps have their own sign-in and cannot use a portal's login page, so Jellyfin is
usually published without one, and some of its routes answer without any sign-in. This gate
stands in front: nothing reaches Jellyfin unless the gate knows the token, and no app changes.
Measured on Jellyfin 12.4.

## How a request is decided

nginx asks the gate about every request (`auth_request`), then streams from Jellyfin directly.
The path decides what is needed. The table, `crates/jellyfin/src/routes.txt`, is generated from
Jellyfin's own API description; **a route it does not name needs a token**.

| Kind | Examples | Needs |
|---|---|---|
| open | the web client's files | nothing |
| own | what apps ask before signing in: `/System/Info/Public`, `/Branding/*`, Quick Connect's start | nothing: the gate answers, from a copy it renews every minute, or with a request of its own made from checked parts |
| media | pictures, streams, subtitles (Jellyfin serves these to anyone) | a known token, or a lease |
| user | everything else | a known token |
| admin | users, keys, settings, logs, plugins | a known token **and** an address in `admin_networks` (or `api_key_networks`: scripts administer with their key) |
| refused | forgotten password; paths that can be read two ways (`..`, `%2e%2e`, `\`) | never |

- **Known** = issued through this gate and not ended since. Jellyfin checks it again itself, so
  the gate can only make access narrower.
- Clients put the token in six different places. All are read, and **every** token in a request
  must be known: a good one does not carry a stolen API key past.
- Every 10 minutes of use a token is confirmed with Jellyfin, so one ended there (disabled user,
  removed device) also ends here. If Jellyfin cannot answer, the token stays.
- **Lease:** some apps fetch pictures and streams without the token. An address that sent a valid
  token may do so too, for media only. It ends after 2 idle hours, 24 hours after the last token,
  or at once when the token ends. IPv6 counts per /64. Everyone behind the same address shares
  it: a neighbour on the same network could fetch a picture whose id they already know.

## Signing in

- **Name and password:** passed to Jellyfin; its answer reaches the app unchanged and the gate
  keeps the token's SHA-256.
- **One-time code:** made at `<base>/code` behind porter, typed in the app's password field.
  8 characters, one use, 10 minutes, thrown away after 10 wrong tries.
- **Quick Connect:** works as usual; the approval itself needs a known token.
- **Browser:** opening Jellyfin leads to porter, then straight in. `browser` chooses between
  `porter` (at once), `choose` (a page that also offers Jellyfin's form, skipped when porter
  already knows them) and `form`.

Signing in without a password (code, browser) is a Quick Connect request the gate makes and
approves with its API key, using the app's own device identity. **Quick Connect must be enabled
in Jellyfin.** The gate checks for a disabled user first, because Jellyfin does not.

Someone who signs out of Jellyfin but not of porter is signed in again on the next visit, as
with any single sign-on.

### Who may use a password

`[[accounts]]` links a porter user to a Jellyfin account and sets `password`: `always`, `local`
(from `admin_networks`) or `never`. `never` also asks the browser route for a second factor.
Unlisted accounts may use their password, except Jellyfin administrators from outside: forgetting
to list one fails closed. 20 failures from one address stop it for 15 minutes.

### Porter's people

With `[people]`, members of the listed groups sign in with porter's name and password, typed into the app or by
Quick Connect, and get a Jellyfin account with only their libraries at the first sign-in. Whoever is paused in porter is
disabled in Jellyfin within a minute; "Sign out everywhere" ends their devices as fast, and kills a one-time code made before it. An account in `[[accounts]]`, or one Jellyfin had first, keeps its devices. A name Jellyfin already has stays its owner's. The owner may choose, on an invite or on a
person's page, an account that Jellyfin had before (never an administrator's or one in `[[accounts]]`): it is linked once the person exists in porter, sees
only their libraries from then on, keeps what was watched, and its old password no longer works here. A new device is told to its person
by mail. The gate asks porter on its inner address (`inside.rs`), with a key; it never sees the database.
Somebody removed in porter is disabled in Jellyfin too, or their account is deleted there, as the owner chose. Only an account
the gate made or linked, found by its id: never an administrator's, never one in `[[accounts]]`, never one that only has the same name. When it
cannot be done, porter's People page says why, and the gate tries again every minute.

An account loses what is not theirs alone when it is made or linked: deleting media, live TV, collections, subtitles, lyrics, other people's
players. Accounts linked before this version are not changed. When a library of the configuration does not exist in Jellyfin, people get the
others, and the owner is told once. When somebody the gate linked was made an administrator in Jellyfin since, the gate leaves the account
alone: paused or removed, they are only signed out here, and the owner is told to do the rest there.

A password alone is enough here, also for people with a second factor: list an account with `password = "never"` to stop that.

### Telling a browser from an app

Only a top-level page load (`Sec-Fetch-Dest: document`) from a browser's user agent, with no
sign of an embedded web view, is sent to porter. In doubt the answer is no, because an app sent
to another site cannot come back. Nothing about access depends on it.

## Setting it up

1. Create an API key in Jellyfin (Dashboard → API Keys). **It can act as any user**; only the gate
   should be able to read it. Turn off legacy authorization, keep Quick Connect on.
2. Configuration: [`examples/jellyfin.toml`](../examples/jellyfin.toml).
3. porter: a rule for Jellyfin's host and `^/porter/` with the policy browsers should meet.
4. nginx. The gate is asked about every request; what it answers itself goes to it; under `/porter/` porter is asked first, as for any site
   (`/_porter` is in [CONFIG.md](CONFIG.md)), and its answer about who it is handed on. In `http`:

   ```nginx
   # A browser is sent to sign in; an app gets the 401 it understands.
   map $jf_signin $jf_401 { default @jf_signin; "" @jf_refused; }
   ```

   In Jellyfin's `server`:

   ```nginx
   auth_request /_gate/verify;
   auth_request_set $jf_signin $upstream_http_x_porter_redirect;
   error_page 401 = $jf_401;

   location / { proxy_pass http://jellyfin:8096; }         # with websockets, as Jellyfin's own documents say
   location = /_gate/verify {
       internal;
       auth_request off;
       proxy_method GET;
       proxy_pass_request_body off;
       proxy_set_header Content-Length "";
       proxy_set_header X-Original-Method $request_method;
       proxy_set_header X-Original-URI $request_uri;
       proxy_set_header X-Real-IP $remote_addr;
       proxy_pass http://gate:8092;
   }
   # Signing in, and what apps ask before it: the gate answers, and refuses these on any other way.
   location ~* "^/+((emby|mediabrowser)/+)?(users/+(authenticatebyname|authenticatewithquickconnect|public)|system/+(info/+public|ping)|branding/+(configuration|css|css\.css|splashscreen)|getutctime|quickconnect/+(enabled|initiate|connect))/*$" {
       auth_request off;
       proxy_set_header X-Real-IP $remote_addr;
       proxy_pass http://gate:8092;
   }
   location @jf_signin { return 302 /porter/start; }
   location @jf_refused { return 401; }
   location /porter/ {
       auth_request /_porter;
       auth_request_set $porter_pass $upstream_http_x_porter_pass;
       error_page 401 = @gate_stranger;      # the gate shows its own page, or sends them to sign in
       proxy_set_header X-Porter-Pass $porter_pass;
       proxy_set_header X-Real-IP $remote_addr;
       proxy_set_header Cookie "";           # the gate needs none here
       proxy_pass http://gate:8092;
   }
   location @gate_stranger {
       proxy_set_header X-Porter-Pass "";
       proxy_set_header X-Real-IP $remote_addr;
       proxy_set_header Cookie "";
       proxy_pass http://gate:8092;
   }
   ```

   The pass is signed for this site and lasts a minute; one that is missing or made up counts as not signed in.
5. Jellyfin's known proxies must include the gate as well as nginx, or it records the gate's
   address for every sign-in.
6. Jellyfin must not be reachable any other way.

### Introducing it without signing anyone out

1. `enforce = false`, `adopt_existing = true`. Nothing is refused. Each request that would be is
   logged as `refused: …`, and existing sign-ins are adopted once Jellyfin confirms whose they are.
   While Jellyfin cannot be asked (down, starting, slow), a token the gate does not know gets a 503,
   which nginx turns into a 500, never a 401: apps forget their sign-in on a 401.
   **A new device can get one such error when Jellyfin itself does not answer for more than 3 seconds.
   Trying again works**, without signing in again.
   One slow answer makes nobody wait: only the third stall in a row pauses the questions, for 2 seconds.
   The state file is written by a thread of its own, so a busy disk holds no request up; a crash can
   lose the last sign-ins, a normal stop does not.
   API keys belong to nobody and are not adopted: list where they are used in `api_key_networks`.
   Every token passes there, so a device only used there is looked up in the background, once,
   or it would be a stranger the day it leaves the house.
2. Read the report until only strangers are left in it, for long enough that every device was used:
   `journalctl -u <the gate's unit> -o short-iso | porter jellyfin-report`
   (with a container: `| podman exec -i <container> porter jellyfin-report`). It lists what would
   have been refused by app, device, address and reason, people apart from strangers. It masks
   ids and anything that looks like a token.
3. `enforce = true`. Leave `adopt_existing` on for rarely used devices, then turn it off: from then
   on a token made by any other route is worthless from outside.

## What it does not do

- It does not make Jellyfin's own code safer for people who are signed in.
- A stolen token works until it is ended, as in Jellyfin itself.
- The gate being down means Jellyfin is down (nginx answers 500): it never fails open.
- Codes and leases are lost on restart; tokens are not.
