// SPDX-License-Identifier: AGPL-3.0-or-later
//! For `tools/compare-rules.py`: rules.json, then one question a line (user, groups, method, host, path, ip,
//! split by tabs) on standard input; the policy for each on standard output.
use std::io::Read;

fn main() -> anyhow::Result<()> {
    let file = std::env::args().nth(1).unwrap_or_default();
    let rules = rules::Rules::parse(&serde_json::from_str(&std::fs::read_to_string(file)?)?)?;
    let mut all = String::new();
    std::io::stdin().read_to_string(&mut all)?;
    for line in all.lines() {
        let f: Vec<&str> = line.split('\t').collect();
        let groups: Vec<String> = f[1].split(',').filter(|g| !g.is_empty()).map(String::from).collect();
        let Some(path) = rules::clean_path(f[4]) else {
            println!("malformed");
            continue;
        };
        let (policy, _) = rules.policy(&rules::Ask {
            user: (!f[0].is_empty()).then_some(f[0]),
            groups: &groups,
            method: f[2],
            host: f[3],
            path_query: &path,
            ip: f[5].parse()?,
        });
        println!("{policy:?}");
    }
    Ok(())
}
