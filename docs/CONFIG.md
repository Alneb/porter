# Setting it up

[`examples/porter.json`](../examples/porter.json) has every setting. What porter does not know, it refuses to start with;
`porter check FILE` says so without starting, and reads the files it names. Meanings are in `crates/porter/src/config.rs`.

- `proxies`: only nginx. It must overwrite `X-Real-IP`; porter believes nothing else about an address.
- `seal_key_file`: 32 random bytes as hex (`openssl rand -hex 32`). Keep it out of the database's backup.
- `home`: your own networks, never the router's own address. From there switching account may ask for nothing, a first key or code can be
  set up, app tokens marked "home only" work, and, with `people_at_home_only`, the owner's pages open.
- `sessions`: in seconds.
- `mail`: a server that speaks TLS from the first byte (port 465, not 587). Without this section every link is shown instead of sent.
- `notify_url`: where the owner is told what needs them: somebody waits to be let in, an invite was used, many wrong tries on one account, the
  owner's own account in a new browser, somebody deleted their account. One POST of `{"title", "body"}` for [Apprise](https://github.com/caronc/apprise-api).
- `people`: accounts that must exist, like Authelia's users file. Their groups follow it at every start. The email and the password
  (`password_hash_file`, argon2id) are the first ones only: people change their own. Without a hash, `porter password FILE NAME`
  prints a link to choose one. Whoever is taken out of the list is paused, not deleted. Everybody else comes with an invite.
- `kept_names`: names an invited person cannot take. Names in `rules` are kept too.
- `rules`: as Authelia's `access_control`. The first that fits counts.
- `openid.key_file`: `openssl genrsa -traditional 3072`.
- `openid.clients`: `secret_hash_file` holds the SHA-256 of the secret as hex; `both`: that group needs two factors. `id_claims`: claims the app
  wants inside the ID token, not only when it asks. `audience`: for an app that reads the access token itself, which is then a signed JWT.
  `logout`: the app's address for [back-channel logout](https://openid.net/specs/openid-connect-backchannel-1_0.html), if it has one: "Sign out
  everywhere" then ends its session too. `http://` only inside your own network.
- `inside`: for `porter jellyfin` only, about people in `groups`. nginx must have no way to it.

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

A request with an app token (`X-Porter-Token`, or `Authorization: Basic` with the name `token`) is asked about at `/tokens/_/verify`, with the same
three headers. 204 is yes, 401 an unknown token, 403 one that is not for this. Take the token out before the app sees it. In `http`:

```nginx
map $http_authorization $basic_token { default ""; "~^Basic dG9rZW46bGtf" 1; }                        # "token:lk_"
map "$http_x_porter_token$basic_token" $has_token { "" ""; default 1; }
map $basic_token $app_authorization { default $http_authorization; 1 ""; }
```

and in the site, before its `location /`:

```nginx
error_page 418 = @token;
location / { if ($has_token) { return 418; }  ... }      # what is above
location @token {
    auth_request /_porter_token;                          # as /_porter, with proxy_pass .../tokens/_/verify
    proxy_set_header X-Porter-Token "";
    proxy_set_header Authorization $app_authorization;
    proxy_pass http://app:8080;
}
```

`GET /health` answers `ok`; `porter health http://127.0.0.1:8090/health` asks it from inside a container that has no other tools.

## What it writes

Everything goes to its own output. Never in it: passwords, links, codes, tokens.

- Each refused try is one line, for a ban by address: ` WARN porter: sign-in refused: wrong code ip=203.0.113.7`; a refused app
  token likewise: `token refused ip=203.0.113.7`. The Jellyfin gate writes ` WARN gate: sign-in refused: …` in the same way.
- Each line of the owner's log is there too, within seconds, for a monitor:
  ` INFO porter: event who="ana" ip=203.0.113.7 kind=signin what="signed in with a password"`. `kind` is `signin`, `refused`, `ways` (passwords,
  keys, links), `people` or `apps`; no address is `-`.
