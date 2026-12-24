# porter

Signing in for a home server, in one program: accounts, invites, passkeys, app codes, access rules for nginx (`auth_request`),
OpenID for apps, app tokens, switching between accounts, and a gate in front of Jellyfin. It means to replace Authelia, a user
directory and latchkey.

**Not ready.** It is not in use anywhere yet, nobody outside has reviewed it, and anything may change. Do not put it in front of
something you care about.

One Rust program, one SQLite file, pages without a web framework, in English and Spanish.

| Command | What it does |
|---|---|
| `porter serve CONFIG` | sign-in, sessions, rules, OpenID, tokens, people |
| `porter jellyfin FILE` | the Jellyfin gate, a process of its own without the database |
| `porter import-try`, `import` | bring people over from Authelia ([docs/MOVING.md](docs/MOVING.md)) |
| `porter compare` | Authelia's real answers beside porter's ([docs/COMPARE.md](docs/COMPARE.md)) |
| `porter check CONFIG`, `jellyfin-check FILE` | is the file right? |
| `porter password CONFIG NAME` | a link to choose a password, for the first sign-in |
| `porter recover CONFIG NAME` | a link for somebody who lost their key |
| `porter health URL` | does it answer? For a container's health check |
| `porter jellyfin-report < LOG` | what the gate would refuse, before it does |

Setting it up: [docs/CONFIG.md](docs/CONFIG.md). To judge it, start with [docs/SECURITY.md](docs/SECURITY.md): what it promises, and what it does not. Then [APPS](docs/APPS.md),
[INVITES](docs/INVITES.md), [SWITCHING](docs/SWITCHING.md), [JELLYFIN](docs/JELLYFIN.md), [UI](docs/UI.md).

## Trying it

```
cargo build --release
openssl rand -hex 32 > seal.key
cp examples/porter.json porter.json      # your names, addresses and files
target/release/porter check porter.json
target/release/porter password porter.json admin   # prints the link where admin chooses a password
target/release/porter serve porter.json
```

Browsers must reach it over https, through nginx: [docs/CONFIG.md](docs/CONFIG.md).

## Working on it

```
cargo test --workspace        # Rust 1.90 or newer
cargo kani -p signin          # the proofs, with Kani installed
```

Found a hole? Please use GitHub's private "Report a vulnerability", not an issue.

AGPL-3.0-or-later.
