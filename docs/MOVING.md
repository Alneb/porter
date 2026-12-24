# Moving people over from Authelia

Tried with Authelia 4.39.28 (database version 29) and invented people. Everything moved unchanged:

| What | Where in Authelia | How |
|---|---|---|
| Password | users file, argon2id text | copied as it is |
| App codes | `totp_configurations.secret` | decrypt |
| Keys | `webauthn_credentials`: `kid`, `public_key`, `sign_count`, ... | decrypt `public_key` |
| User ids for apps | `user_opaque_identifier` | copied as they are; apps know people by them |

Decrypting: AES-256-GCM, 12-byte nonce in front. Key: HKDF-SHA256 of the storage key, no salt, info `authelia:kdf:storage:encryption_key:v1`.
Bound to `authelia:storage:TABLE:COLUMN:ROW`, where ROW is the username, or `KID:RPID` for keys. Database versions up to 25 did it
differently; the importer takes 29 only.

Not tried yet: a real security key signing in after the move (needs `webauthn_users.userid` for keys that sign in without a name), and a
real server's data. Keys work only at the address they were made for, so porter must answer at the same one.

Destroy the working copies of Authelia's database and key afterwards. Going back must carry pauses, removals, revoked keys **and changed passwords**, and clear Authelia's old sessions and refresh tokens.

## The importer (`import.rs`)
`porter import-try CONFIG AUTHELIA_DB USERS_YML STORAGE_KEY_FILE [LATCHKEY_TOKENS [LATCHKEY_SWITCHING]]` says what would happen; `porter import` does it, only into
an empty porter, all or nothing: so before the first start, which makes the people listed in the configuration. It stops at another database version, an unknown field, passwords that are not argon2id, app codes other than
SHA1/6/30, or apps with a sector. It leaves out, and says so: keys for another address or suspected of being copied, whatever belongs to
somebody not in the users file, details porter would not take. All app codes from before the move count as used.
What switching to an account asks for comes along with its PIN; somebody whose switching asks for a key none of which came along signs in again
instead. Not brought: sessions, apps' refresh tokens. Everybody signs in once more.
