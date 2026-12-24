# Beside Authelia, before the switch

Check every answer Authelia gives, for a week or so, against porter's rules. Porter is not asked, so it cannot slow down, break or open anything.

1. nginx writes one line for each question it asked Authelia, as JSON: `said` (the status), `user`, `groups`, `ip`,
   `method`, `host`, `path`. The path goes **without its query**, which can hold tokens. Keep the file private, and not for long.
   Tried in nginx 1.27: `auth_request_set` in the protected location is enough, also for a 401 that
   `error_page` sends elsewhere. Never give these variables a first value with `set` at server level: nginx runs it
   again after that redirect, and every 401 would be logged as "not asked".
2. `porter compare rules.json people.json < questions.log` counts what is the same and lists every kind of difference.
   `rules.json` is Authelia's `access_control`, `people.json` is `{"name": {"groups": [...]}}`.

What the log cannot tell: who was refused, and with how many factors somebody came in. Those are covered by
`tools/compare-rules.py` (thousands of made-up questions to a real Authelia) and by the tests with whole browsers.
A refusal that fits only one of the people counts as "fitting", not as "same".
Switch when "different" is 0, or when you can explain each one.
