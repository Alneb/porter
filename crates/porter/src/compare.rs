// SPDX-License-Identifier: AGPL-3.0-or-later
//! `porter compare RULES PEOPLE < LOG`: what Authelia really answered, beside what porter would have said
//! (docs/COMPARE.md). It reads nginx's log of the questions and decides nothing for anybody.
//!
//! Authelia names the visitor only when it lets them in. For a refusal porter's answer has to fit
//! somebody: nobody signed in, or one of the people. What that cannot tell apart is counted as such.

use std::collections::BTreeMap;
use std::io::BufRead;
use std::net::IpAddr;

use anyhow::{Context, Result};
use rules::{Answer, Ask, Proof, Rules};
use serde::Deserialize;

/// One question. The address comes without its query, which may hold secrets.
#[derive(Deserialize)]
struct Line {
    /// Authelia's status; empty when nginx did not ask it.
    said: String,
    user: String,
    groups: String,
    ip: IpAddr,
    method: String,
    host: String,
    path: String,
}

#[derive(Deserialize)]
struct Known {
    groups: Vec<String>,
}

type People = BTreeMap<String, Known>;

#[derive(Debug, PartialEq, Eq)]
enum Found {
    Same,
    /// It fits, but only because the log does not say who asked.
    Fits,
    Different(Answer),
}

pub fn run(rules: &str, people: &str, log: impl BufRead) -> Result<String> {
    let rules = Rules::parse(&serde_json::from_str(rules).context("the rules")?)?;
    let people: People = serde_json::from_str(people).context("the people")?;
    let (mut same, mut fits, mut not_asked, mut odd) = (0_u64, 0_u64, 0_u64, 0_u64);
    let mut different: BTreeMap<String, u64> = BTreeMap::new();
    // Bytes: whoever scans us may send what is no UTF-8.
    for line in log.split(b'\n') {
        let line = String::from_utf8_lossy(&line?).into_owned();
        if line.trim().is_empty() {
            continue;
        }
        let Ok(l) = serde_json::from_str::<Line>(&line) else {
            odd += 1;
            continue;
        };
        let Ok(said) = l.said.parse::<u16>() else {
            not_asked += 1;
            continue;
        };
        match judge(&rules, &people, &l, said) {
            Some(Found::Same) => same += 1,
            Some(Found::Fits) => fits += 1,
            Some(Found::Different(porter)) => {
                // The first folder is enough to find the rule, and keeps names of files out.
                let folder = l.path.split('/').nth(1).unwrap_or_default();
                let who = if l.user.is_empty() { "?" } else { &l.user };
                let what = format!(
                    "{said} but porter {porter:?}: {} {}/{folder} as {who} from {}",
                    l.method, l.host, l.ip
                );
                *different.entry(what).or_default() += 1;
            }
            None => odd += 1,
        }
    }
    let total: u64 = different.values().sum();
    let mut out =
        format!("same {same}, fitting {fits}, different {total}, not asked {not_asked}, not readable {odd}\n");
    let mut all: Vec<_> = different.into_iter().collect();
    all.sort_by_key(|(_, n)| std::cmp::Reverse(*n));
    for (what, n) in all {
        out.push_str(&format!("{n:>8}  {what:?}\n"));
    }
    Ok(out)
}

fn judge(rules: &Rules, people: &People, l: &Line, said: u16) -> Option<Found> {
    let groups: Vec<String> = l
        .groups
        .split(',')
        .filter(|g| !g.is_empty())
        .map(String::from)
        .collect();
    let path = rules::clean_path(&l.path);
    let ask = |user: Option<&str>, groups: &[String], proof| {
        let Some(path) = &path else { return Answer::Refuse };
        let a = Ask {
            user,
            groups,
            host: &l.host,
            path_query: path,
            method: &l.method,
            ip: l.ip.to_canonical(),
        };
        rules.answer(&a, proof)
    };
    let nobody = ask(None, &[], Proof::None);
    Some(match said {
        200 if l.user.is_empty() => match nobody {
            Answer::Open => Found::Same,
            other => Found::Different(other),
        },
        // How many factors they had is not in the log: with two, porter has to let them in too.
        200 => match ask(Some(&l.user), &groups, Proof::Two) {
            Answer::Open => Found::Same,
            other => Found::Different(other),
        },
        401 | 403 => {
            let asks = |a| matches!(a, Answer::SignIn | Answer::SecondFactor);
            let agrees = |a| if said == 403 { a == Answer::Refuse } else { asks(a) };
            let somebody = || {
                people.iter().any(|(name, k)| {
                    [Proof::One, Proof::Two]
                        .into_iter()
                        .any(|p| agrees(ask(Some(name), &k.groups, p)))
                })
            };
            if agrees(nobody) {
                Found::Same
            } else if somebody() {
                Found::Fits
            } else {
                Found::Different(nobody)
            }
        }
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::run;

    const RULES: &str = r#"{"default_policy": "deny", "networks": [{"name": "home", "networks": ["192.0.2.0/24"]}], "rules": [
        {"domain": "router.example.org", "subject": [["group:admin"]], "policy": "two_factor"},
        {"domain": "router.example.org", "policy": "deny"},
        {"domain": "*.example.org", "networks": ["home"], "policy": "bypass"},
        {"domain": "*.example.org", "subject": [["group:user"]], "policy": "two_factor"}]}"#;
    const PEOPLE: &str = r#"{"ana": {"groups": ["user"]}, "admin": {"groups": ["admin"]}}"#;

    fn line(said: &str, user: &str, groups: &str, ip: &str, host: &str) -> String {
        format!(
            r#"{{"said":"{said}","user":"{user}","groups":"{groups}","ip":"{ip}","method":"GET","host":"{host}","path":"/a/secret-name"}}"#
        )
    }

    fn first(lines: &[String]) -> String {
        let out = run(RULES, PEOPLE, lines.join("\n").as_bytes()).unwrap();
        out.lines().next().unwrap().into()
    }

    const PHOTOS: &str = "photos.example.org";
    const ROUTER: &str = "router.example.org";
    const HOME: &str = "192.0.2.9";
    const AWAY: &str = "203.0.113.9";

    #[test]
    fn what_agrees() {
        let same = [
            line("200", "ana", "user", AWAY, PHOTOS),
            line("200", "", "", HOME, PHOTOS),
            line("200", "admin", "admin", AWAY, ROUTER),
            line("401", "", "", AWAY, ROUTER),
        ];
        assert_eq!(
            first(&same),
            "same 4, fitting 0, different 0, not asked 0, not readable 0"
        );
        // Only somebody signed in is refused there; and what nginx answered by itself.
        let rest = [
            line("403", "", "", HOME, ROUTER),
            line("", "", "", HOME, PHOTOS),
            line("500", "", "", HOME, PHOTOS),
            "{".into(),
        ];
        assert_eq!(
            first(&rest),
            "same 0, fitting 1, different 0, not asked 1, not readable 2"
        );
    }

    #[test]
    fn what_does_not() {
        let wrong = [
            line("200", "ana", "user", AWAY, ROUTER),
            line("200", "", "", AWAY, PHOTOS),
            line("401", "", "", HOME, PHOTOS),
            line("403", "", "", HOME, PHOTOS),
        ];
        let out = run(RULES, PEOPLE, wrong.join("\n").as_bytes()).unwrap();
        assert!(out.starts_with("same 0, fitting 0, different 4"), "{out}");
        assert!(!out.contains("secret-name"));
    }
}
