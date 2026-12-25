//! Opt-in rule packs for the tools that do the most damage in one call:
//! databases, git, cloud and containers. Each pack is a TOML file built into
//! openpet. Turning one on adds its rules after the policy's own. A pack can
//! only ask or deny, so turning one on never lets through what was blocked.

use crate::paths::Paths;
use crate::policy::Policy;

pub const PACKS: &[(&str, &str)] = &[
    ("databases", include_str!("../packs/databases.toml")),
    ("git", include_str!("../packs/git.toml")),
    ("cloud", include_str!("../packs/cloud.toml")),
    ("containers", include_str!("../packs/containers.toml")),
];

pub fn text(name: &str) -> Option<&'static str> {
    PACKS.iter().find(|(n, _)| *n == name).map(|(_, t)| *t)
}

/// The pack's one-line summary.
pub fn about(name: &str) -> String {
    text(name)
        .and_then(|t| toml::from_str::<toml::Table>(t).ok())
        .and_then(|t| t.get("about")?.as_str().map(str::to_string))
        .unwrap_or_default()
}

/// The packs turned on, in the order they were turned on. A name openpet
/// doesn't know is an error, so the guard blocks rather than quietly running
/// without rules the user asked for.
pub fn enabled(paths: &Paths) -> Result<Vec<String>, String> {
    let body = match std::fs::read_to_string(paths.packs()) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("can't read {}: {e}", paths.packs().display())),
    };
    let mut out: Vec<String> = Vec::new();
    for line in body.lines() {
        let name = line.trim();
        if name.is_empty() || name.starts_with('#') {
            continue;
        }
        if text(name).is_none() {
            return Err(format!(
                "{}: no pack called `{name}` (known: {})",
                paths.packs().display(),
                names().join(", ")
            ));
        }
        if !out.iter().any(|n| n == name) {
            out.push(name.to_string());
        }
    }
    Ok(out)
}

pub fn names() -> Vec<&'static str> {
    PACKS.iter().map(|(n, _)| *n).collect()
}

fn save(paths: &Paths, list: &[String]) -> Result<(), String> {
    crate::paths::make_private_dir(&paths.home)
        .map_err(|e| format!("can't make {}: {e}", paths.home.display()))?;
    let mut body =
        String::from("# Rule packs openpet adds to the policy. Change with `openpet packs`.\n");
    for n in list {
        body.push_str(n);
        body.push('\n');
    }
    let tmp = paths.packs().with_extension("tmp");
    std::fs::write(&tmp, body)
        .and_then(|_| std::fs::rename(&tmp, paths.packs()))
        .map_err(|e| format!("can't write {}: {e}", paths.packs().display()))
}

/// Add the named packs' rules to a policy.
pub fn add_to(policy: &mut Policy, names: &[String]) -> Result<(), String> {
    for n in names {
        let t = text(n).ok_or_else(|| format!("no pack called `{n}` (known: {})", names_list()))?;
        policy.add_pack(n, t)?;
    }
    Ok(())
}

fn names_list() -> String {
    names().join(", ")
}

/// `openpet packs [list | show NAME | enable NAME... | disable NAME...]`.
pub fn run(paths: &Paths, rest: &[String]) -> i32 {
    let sub = rest.first().map(String::as_str).unwrap_or("list");
    let args = rest.get(1..).unwrap_or(&[]);
    let on = match enabled(paths) {
        Ok(v) => v,
        Err(e) if sub == "disable" || sub == "list" => {
            // Still let the user see and fix a broken list.
            eprintln!("openpet: {e}");
            if sub == "list" {
                return 1;
            }
            Vec::new()
        }
        Err(e) => {
            eprintln!("openpet: {e}");
            return 1;
        }
    };
    match sub {
        "list" | "ls" => {
            for n in names() {
                let mark = if on.iter().any(|o| o == n) {
                    "on "
                } else {
                    "off"
                };
                println!("  {mark}  {n:<11} {}", about(n));
            }
            println!(
                "\nTurn one on with `openpet packs enable NAME`; see its rules with `openpet packs show NAME`."
            );
            0
        }
        "show" => match args.first().and_then(|n| text(n)) {
            Some(t) => {
                print!("{t}");
                0
            }
            None => {
                eprintln!("openpet: packs show NAME, one of: {}", names_list());
                2
            }
        },
        "enable" | "disable" => {
            if args.is_empty() {
                eprintln!("openpet: packs {sub} NAME, one of: {}", names_list());
                return 2;
            }
            let mut list = on;
            for n in args {
                if text(n).is_none() {
                    eprintln!("openpet: no pack called `{n}` (known: {})", names_list());
                    return 2;
                }
                if sub == "enable" {
                    if !list.iter().any(|o| o == n) {
                        list.push(n.clone());
                    }
                } else {
                    list.retain(|o| o != n);
                }
            }
            // Check the result loads before saving it, so a bad pack never
            // leaves the guard blocking everything.
            let mut check = Policy::builtin();
            if let Err(e) = add_to(&mut check, &list) {
                eprintln!("openpet: {e}");
                return 1;
            }
            if let Err(e) = save(paths, &list) {
                eprintln!("openpet: {e}");
                return 1;
            }
            let shown = if list.is_empty() {
                "none".to_string()
            } else {
                list.join(", ")
            };
            println!("Packs on: {shown}");
            0
        }
        other => {
            eprintln!("openpet: unknown packs command `{other}`: list, show, enable or disable");
            2
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::Decision;
    use crate::call::Target;
    use crate::policy::Scope;
    use serde_json::json;

    fn tmp() -> Paths {
        let d = std::env::temp_dir().join(format!(
            "openpet-packs-{}-{}",
            std::process::id(),
            crate::util::now_unix_ms()
        ));
        Paths::new(d)
    }

    #[test]
    fn every_pack_loads_and_only_asks_or_denies() {
        for n in names() {
            let mut p = Policy::builtin();
            let before = p.rules.len();
            p.add_pack(n, text(n).unwrap()).unwrap();
            assert!(p.rules.len() > before, "{n} adds rules");
            assert!(!about(n).is_empty(), "{n} has an about line");
        }
        let allow = "about = \"x\"\n[[rule]]\nid = \"a\"\ndecision = \"allow\"\ntools = [\"@shell\"]\npatterns = ['x']\nreason = \"x\"\n";
        assert!(Policy::builtin().add_pack("bad", allow).is_err());
    }

    fn with(pack: &str, cmd: &str) -> (Decision, String) {
        let mut p = Policy::builtin();
        p.add_pack(pack, text(pack).unwrap()).unwrap();
        rule_for(&p, cmd)
    }

    /// The pack alone, so a built-in rule that also asks can't hide it.
    fn only(pack: &str, cmd: &str) -> (Decision, String) {
        let mut p = Policy {
            default: Decision::Allow,
            rules: Vec::new(),
        };
        p.add_pack(pack, text(pack).unwrap()).unwrap();
        rule_for(&p, cmd)
    }

    fn rule_for(p: &Policy, cmd: &str) -> (Decision, String) {
        let scope = Scope::new(&Paths::new("/home/kris/.openpet".into()), "/home/kris/proj");
        let v = p.decide(
            "Bash",
            &Target::of("Bash", &json!({ "command": cmd })),
            &scope,
        );
        (v.decision, v.rule)
    }

    /// A pack, what it denies, what it asks on, and what it leaves alone.
    type Case<'a> = (&'a str, &'a [&'a str], &'a [&'a str], &'a [&'a str]);

    /// What each pack must catch, and everyday commands it must leave as the
    /// policy alone would have them.
    #[test]
    fn packs_catch_what_they_say_and_leave_the_rest() {
        let cases: &[Case] = &[
            (
                "databases",
                &[
                    "npx prisma migrate reset --force",
                    "npx prisma db push --force-reset",
                    "prisma db push --accept-data-loss",
                    "psql $DATABASE_URL -c 'DROP TABLE users'",
                    "psql -c \"drop database app\"",
                    "mysql -e 'TRUNCATE TABLE orders'",
                    "psql -c 'DELETE FROM users'",
                    "supabase db reset",
                    "bin/rails db:drop",
                    "python manage.py flush --noinput",
                    "pnpm run db:reset",
                    "dropdb app_production",
                    "redis-cli -h prod FLUSHALL",
                    "bash -c 'npx prisma migrate reset'",
                ],
                &[
                    "npx prisma migrate dev --name init",
                    "bin/rails db:migrate",
                    "psql -c \"UPDATE users SET plan='pro' WHERE id=1\"",
                ],
                &[
                    "npx prisma generate",
                    "psql -c 'SELECT * FROM users'",
                    "psql -c 'DELETE FROM sessions WHERE expires < now()'",
                    "truncate -s 0 app.log",
                    "cargo test drop_table_is_denied",
                ],
            ),
            (
                "git",
                &[
                    "git push origin +main",
                    "git push --mirror backup",
                    "gh repo delete kmondlane/x --yes",
                ],
                &[
                    "git reset --hard HEAD~3",
                    "git clean -fdx",
                    "git branch -D feature",
                    "git push origin --delete feature",
                    "git push origin :feature",
                    "git checkout -- .",
                    "git restore .",
                    "git stash clear",
                    "git filter-repo --path secrets.txt --invert-paths",
                ],
                &[
                    "git status",
                    "git push origin main",
                    "git branch -a",
                    "git checkout -b fix/x",
                    "git stash",
                ],
            ),
            (
                "cloud",
                &[
                    "railway volume delete data",
                    "railway down",
                    "vercel remove my-app --yes",
                    "aws s3 rm s3://bucket --recursive",
                    "aws s3 rb s3://bucket --force",
                    "aws ec2 terminate-instances --instance-ids i-1",
                    "aws rds delete-db-instance --db-instance-identifier prod",
                    "gcloud sql instances delete prod",
                    "kubectl delete namespace prod",
                    "helm uninstall api",
                    "terraform destroy -auto-approve",
                    "terraform apply -destroy",
                    "fly apps destroy my-app",
                    "heroku pg:reset DATABASE_URL",
                ],
                &[
                    "terraform apply",
                    "kubectl apply -f deploy.yaml",
                    "kubectl scale deploy api --replicas=0",
                    "vercel --prod",
                    "railway up",
                    "aws s3api put-bucket-policy --bucket b --policy file://p.json",
                    "gcloud run deploy api --source .",
                ],
                &[
                    "kubectl get pods",
                    "terraform plan",
                    "aws s3 ls",
                    "gcloud config list",
                    "vercel logs my-app",
                ],
            ),
            (
                "containers",
                &[
                    "docker system prune -af --volumes",
                    "docker volume rm pgdata",
                    "docker volume prune -f",
                    "docker compose down -v",
                    "docker run -v /:/host alpine",
                ],
                &[
                    "docker rm -f api",
                    "docker image prune -a",
                    "docker run --privileged alpine",
                    "docker run -v /var/run/docker.sock:/var/run/docker.sock x",
                ],
                &[
                    "docker ps",
                    "docker compose up -d",
                    "docker compose down",
                    "docker build -t x .",
                ],
            ),
        ];
        for (pack, deny, ask, leave) in cases {
            for cmd in *deny {
                let (dec, rule) = only(pack, cmd);
                assert_eq!(dec, Decision::Deny, "{pack} should deny {cmd}");
                assert!(rule.starts_with(&format!("{pack}/")), "{cmd}: {rule}");
                // And it still denies beside the built-in rules.
                assert_eq!(with(pack, cmd).0, Decision::Deny, "{cmd}");
            }
            for cmd in *ask {
                let (dec, rule) = only(pack, cmd);
                assert_eq!(dec, Decision::Ask, "{pack} should ask on {cmd} ({rule})");
                assert!(rule.starts_with(&format!("{pack}/")), "{cmd}: {rule}");
            }
            for cmd in *leave {
                let (dec, rule) = only(pack, cmd);
                assert_eq!(dec, Decision::Allow, "{pack} caught {cmd} with {rule}");
            }
        }
    }

    #[test]
    fn the_agent_cannot_turn_packs_off() {
        let (dec, rule) = with("git", "openpet packs disable git");
        assert_eq!((dec, rule.as_str()), (Decision::Deny, "guard-setup"));
        let (_, rule) = with("git", "openpet packs enable databases");
        assert_ne!(rule, "guard-setup");
    }

    #[test]
    fn enable_and_disable_round_trip() {
        let p = tmp();
        assert!(enabled(&p).unwrap().is_empty());
        assert_eq!(
            run(&p, &["enable".into(), "git".into(), "databases".into()]),
            0
        );
        assert_eq!(run(&p, &["enable".into(), "git".into()]), 0);
        assert_eq!(enabled(&p).unwrap(), vec!["git", "databases"]);
        assert_eq!(run(&p, &["disable".into(), "git".into()]), 0);
        assert_eq!(enabled(&p).unwrap(), vec!["databases"]);
        assert_eq!(run(&p, &["enable".into(), "nope".into()]), 2);
        assert_eq!(enabled(&p).unwrap(), vec!["databases"]);
        let loaded = crate::guard::load_policy(&p).unwrap();
        assert!(loaded.rules.iter().any(|r| r.id == "databases/db-wipe"));
        std::fs::write(p.packs(), "databases\nnope\n").unwrap();
        assert!(enabled(&p).is_err(), "an unknown pack fails closed");
        assert!(
            crate::guard::load_policy(&p).is_err(),
            "so the guard blocks"
        );
        let _ = std::fs::remove_dir_all(&p.home);
    }
}
