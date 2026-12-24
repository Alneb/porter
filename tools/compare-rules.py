#!/usr/bin/env python3
"""Ask real Authelia and porter the same made-up questions about the same rules; every answer must agree.
usage: tools/compare-rules.py RULES.json ASK_PROGRAM [HOW_MANY]     (ASK_PROGRAM: cargo build -p rules --example ask)
"""

import collections, json, pathlib, random, re, shlex, subprocess, sys, tempfile

rules, ask, n = pathlib.Path(sys.argv[1]), sys.argv[2], int(sys.argv[3]) if len(sys.argv) > 3 else 1500
R = json.loads(rules.read_text())
rnd = random.Random(1)
L = lambda v: v if isinstance(v, list) else [] if v is None else [v]
hosts = sorted({d.replace("*", s) for r in R["rules"] for d in L(r["domain"]) for s in ("x", "a.b")})
zone = hosts[0].split(".", 1)[1]
hosts += [zone, "evil-" + zone, "nowhere.test"]
paths = ["/", "/x", "/?a=1", "//x", "/x/../y"]
for r in R["rules"]:
    for p in L(r.get("resources")):
        b = re.match(r"\^?((?:\\?[/\w.-])*)", p)[1].replace("\\", "") or "/"
        paths += [
            b,
            b + "/",
            b + "/a",
            b + "?a=1",
            b + "x",
            "/z/.." + b,
            "/" + b,
            b[:-1] + "%%%02x" % ord(b[-1]),
            b.upper(),
        ]
subs = [s for r in R["rules"] for x in L(r.get("subject")) for s in L(x)]
users = sorted({s[5:] for s in subs if s.startswith("user:")}) + ["bob", "stranger", ""]
groups = sorted({s[6:] for s in subs if s.startswith("group:")}) + ["other"]
ips = ["203.0.113.7", "10.255.255.1", "2001:db8::7"]
for c in [c for x in R.get("networks", []) for c in L(x["networks"])] + [
    c for r in R["rules"] for c in L(r.get("networks")) if "/" in c
]:
    a = c.split("/")[0]
    ips += [a, re.sub(r"\d+$", lambda m: str(min(int(m[0]) + 9, 254)), a)] if "." in a else [a]
qs = []
for _ in range(n):
    u = rnd.choice(users)
    g = rnd.sample(groups, rnd.randint(0, min(2, len(groups)))) if u else []
    qs.append(
        (
            u,
            ",".join(g),
            rnd.choice(["GET", "GET", "POST", "DELETE"]),
            rnd.choice(hosts),
            rnd.choice(paths),
            rnd.choice(ips),
        )
    )
mine = subprocess.run(
    [ask, rules], input="\n".join("\t".join(q) for q in qs), text=True, capture_output=True, check=True
).stdout.split()
with tempfile.TemporaryDirectory() as d:
    d = pathlib.Path(d)
    (d / "c.yml").write_text(json.dumps({"access_control": R}))
    (d / "ask.sh").write_text(
        "".join(
            "echo \"@$(authelia access-control check-policy --config /t/c.yml --url %s --method %s --ip %s --username %s --groups %s 2>&1 | tr '\\n' ' ')\"\n"
            % tuple(map(shlex.quote, (f"https://{h}{p}", m, ip, u, g)))
            for u, g, m, h, p, ip in qs
        )
    )
    out = subprocess.run(
        [
            "podman",
            "run",
            "--rm",
            "--network=none",
            "-v",
            f"{d}:/t:ro,Z",
            "--entrypoint",
            "sh",
            "docker.io/authelia/authelia:4.39.28",
            "/t/ask.sh",
        ],
        capture_output=True,
        text=True,
    ).stdout
theirs = [l[1:] for l in out.splitlines() if l.startswith("@")]
if len(theirs) != n or len(mine) != n:
    sys.exit(f"asked {n}, got {len(theirs)} and {len(mine)}: {theirs[:2]}")
bad = 0
seen = collections.Counter()
for q, m, t in zip(qs, mine, theirs):
    # Nobody signed in: "rule 4 will potentially be applied, if not rule 5". In use, Authelia then asks for what 4 wants.
    k = re.findall(r"policy '(\w+)'", t)
    a = k[0 if "potentially" in t else -1].replace("_", "") if k else "?"
    seen[a] += 1
    if a != m.lower():
        bad += 1
        if bad <= 8:
            print("DIFFERENT", q, "porter:", m, "authelia:", t[:300])
print(f"{n} questions, {bad} different answers; {dict(seen)}")
sys.exit(bool(bad))
