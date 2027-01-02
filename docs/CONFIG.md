# Setting it up

[`examples/porter.json`](../examples/porter.json) has every setting. What porter does not know, it refuses to start with;
`porter check FILE` says so without starting, and reads the files it names. It does not open the database, so it cannot see that a name
in `people` is taken by somebody who was invited or removed: `serve` then leaves that person out, writes an error and tells the owner. Meanings are in `crates/porter/src/config.rs`.

- `proxies`: only nginx. It must overwrite `X-Real-IP`; porter believes nothing else about an address.
- `seal_key_file`: 32 random bytes as hex (`openssl rand -hex 32`). Keep it out of the database's backup.
- `home`: your own networks, never the router's own address. From there switching account may ask for nothing, a first key or code can be
  set up, app tokens marked "home only" work, and, with `people_at_home_only`, the owner's pages open.
- `sessions`: in seconds.
- `mail`: a server that speaks TLS from the first byte (port 465, not 587). Without this section every link is shown instead of sent, and nobody hears that an app token ends soon.
- `notify_url`: where the owner is told what needs them: somebody waits to be let in, an invite was used, many wrong tries on one account, the
  owner's own account in a new browser, somebody deleted their account. One POST of `{"title", "body"}` for [Apprise](https://github.com/caronc/apprise-api).
- `people`: accounts that must exist, like Authelia's users file. Their groups follow it at every start. The email and the password
  (`password_hash_file`, argon2id) are the first ones only: people change their own. Without a hash, `porter password FILE NAME`
  prints a link to choose one. Whoever is taken out of the list is paused, not deleted. Everybody else comes with an invite.
- `includes`: `{"user": ["films", "music"]}`: whoever is in "user" is in the other two as well, and in what those include. Rules, `opens` and
  porter's helpers count all of them. porter refuses to start with a loop, or with a group in `gives` that leads to the owner's.
- `gives`: the groups the owner can tick for somebody. The pages show the group itself, what is in it, and beside it `app` and `name`:
  `{"group": "music-guest", "app": "Music", "name": "as a guest"}` is "Music: as a guest". What is in a ticked group is not offered again.
  An app is told every group somebody is in, by a claim or by `Remote-Groups`, except those below another of theirs with the same `app`:
  it hears "music", and not "music-guest" too.
- `"password_enough": true` in an entry of `gives`: when the owner ticks it, "A password is enough" is ticked already, and can be
  unticked. Nothing changes for who has the group, or gets it through another one. Not for a group that includes others.
  The owner says it for each person and group, also for groups from `people`, where it starts unticked; never for `owner_group`.
- A tick stays stored when its group leaves `gives`: it opens nothing meanwhile, porter names it at every start, and it counts again
  when the group is back. A group that gets another name has to be ticked anew. What people have from `people` follows the file, and so
  does everything that comes with another group.
- The owner is who has `owner_group` in `people`. A group that includes it does not make one.
- `tokens_for`: only people in one of these groups see app tokens and can make them. Left out: everybody. Asked again at every use:
  the tokens of whoever is in none of them any more open nothing, and work again once they are back. Nothing is deleted, also when this list changes.
- `kept_names`: names an invited person cannot take. Names in `rules` are kept too.
- `rules`: as Authelia's `access_control`. The first that fits counts.
- `openid.key_file`: `openssl genrsa -traditional 3072`.
- `openid.clients`: `secret_hash_file` holds the SHA-256 of the secret as hex; `both`: that group needs two factors. `id_claims`: claims the app
  wants inside the ID token, not only when it asks. `audience`: for an app that reads the access token itself, which is then a signed JWT.
  `logout`: the app's address for [back-channel logout](https://openid.net/specs/openid-connect-backchannel-1_0.html), if it has one: "Sign out
  everywhere" then ends its session too. `http://` only inside your own network.
  `hands_on`: true for an app whose web address sends people on to a program on their device, as Vaultwarden's does for Bitwarden's apps:
  browsers block that after a form, so a page with a button comes between.
- `always_both`: apps that nobody opens with only a password, whatever the owner ticks and whatever `rules` or `opens` say:
  `[{"app": "Vaultwarden", "clients": ["vaultwarden"], "sites": ["vault.example.org"]}]`. `app` is for the pages, `clients` are ids in
  `openid.clients`, `sites` hosts that nginx asks porter about; one of the two may be left out. What a rule leaves open to anybody (`bypass`)
  stays open. An app somebody had opened with only a password is not renewed either. Not for Jellyfin's own apps, which come through the gate.
- `inside`: for `porter jellyfin` only, about people in `groups`. nginx must have no way to it.
- `helpers`: programs of your own that end removed people in other apps, each with its key and the apps it answers for (below).

nginx asks before every request to a site:

```nginx
location / {
    auth_request /_porter;
    auth_request_set $porter_user $upstream_http_remote_user;
    auth_request_set $porter_to $upstream_http_location;
    error_page 401 =302 $porter_to;
    error_page 403 =302 https://auth.example.org/refused?rd=https://$host$request_uri;   # "not with this account"
    proxy_set_header Remote-User $porter_user;
    proxy_pass http://app:8080;
}
location = /_porter {
    internal;
    proxy_pass http://porter:8090/api/authz/auth-request;
    proxy_pass_request_body off;
    proxy_set_header Content-Length "";
    proxy_set_header X-Original-URL https://$host$request_uri;   # never $http_host: the visitor writes that one
    proxy_set_header X-Original-Method $request_method;
    proxy_set_header X-Real-IP $remote_addr;
}
```

Take the cookie `__Secure-porter-site` out before passing a request to an app: it opens every site its person can open.

Links hold a code after the `?`. Leave the query out of nginx's log for porter's own address.

A request with an app token (`X-Latchkey-Token`, which the pages tell people to use, `X-Porter-Token`, or `Authorization: Basic` with the name `token`) is asked about at `/tokens/_/verify`, with the same
three headers. 204 is yes, 401 an unknown token, 403 one that is not for this. Take the token out before the app sees it. In `http`:

```nginx
map $http_authorization $basic_token { default ""; "~^Basic dG9rZW46bGtf" 1; }                        # "token:lk_"
map "$http_x_latchkey_token$http_x_porter_token$basic_token" $has_token { "" ""; default 1; }
map $basic_token $app_authorization { default $http_authorization; 1 ""; }
```

and in the site, before its `location /`:

```nginx
error_page 418 = @token;
location / { if ($has_token) { return 418; }  ... }      # what is above
location @token {
    auth_request /_porter_token;                          # as /_porter, with proxy_pass .../tokens/_/verify
    proxy_set_header X-Latchkey-Token "";
    proxy_set_header X-Porter-Token "";
    proxy_set_header Authorization $app_authorization;
    proxy_pass http://app:8080;
}
```

`GET /health` answers `ok`; `porter health http://127.0.0.1:8090/health` asks it from inside a container that has no other tools.

## Removed people, and their accounts in the apps

Removing somebody asks what happens to what they have in the apps: *archive* (locked, everything kept) or *delete*. Somebody who deletes their
own account is archived; the owner can turn that into deleted later, under Removed on the People page. `porter jellyfin` does it for
Jellyfin. For another app, a program of yours asks porter every minute or so, at `inside.listen`:

```json
"helpers": [{ "key_file": "/run/secrets/music.key", "apps": ["Music"] }]
```

`GET /inside/gone` with the header `X-Porter-Key` answers with everybody removed for whom one of its apps is still open:

```json
[{ "id": "...", "name": "ana", "known_as": null, "groups": ["music"], "how": "archive", "at": 1700000000, "apps": ["Music"] }]
```

Only apps they could open at some time are listed: `apps` must be spelled like the `app` of an entry in `gives`, or like its `name` where it has
no `app`; porter remembers every group somebody ever had, with all it included. An app without such an entry is never asked, and each start warns of it.
`id` is what apps get as `sub`: go by that, never by the name: an account of the same name may be somebody else's. `groups` is all they were in. Then, for each app,
`POST /inside/gone`:

```json
{ "app": "Music", "name": "ana", "how": "archive", "done": true, "note": "their playlists are kept" }
```

or `"done": false` with an `"error"`. The owner sees both, up to 200 characters. They stay on the list until `done`. The answer is `false` when
the owner wants something else by now, or never asked for that app: ask again. An app where they had nothing is done too. Such a key is good for nothing but this, and only for
its own apps. People removed by a porter that did not have this yet are not on the list.

## What it writes

Everything goes to its own output. Never in it: passwords, links, codes, tokens.

- Each refused try is one line, for a ban by address: ` WARN porter: sign-in refused: wrong code ip=203.0.113.7`; a refused app
  token likewise: `token refused ip=203.0.113.7`. The Jellyfin gate writes ` WARN gate: sign-in refused: …` in the same way.
- Each line of the owner's log is there too, within seconds, for a monitor:
  ` INFO porter: event who="ana" ip=203.0.113.7 kind=signin what="signed in with a password"`. `kind` is `signin`, `refused`, `ways` (passwords,
  keys, links), `people` or `apps`; no address is `-`.
