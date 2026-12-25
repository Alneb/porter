// SPDX-License-Identifier: AGPL-3.0-or-later
//! Porter's people: their password is checked there, their Jellyfin account is made
//! at the first sign-in with a password nobody knows, and being paused there ends it here.
//!
//! Which Jellyfin account is whose is remembered by its id, never guessed from a name. A
//! Jellyfin administrator is never signed in, changed or disabled this way.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};
use inside::{Accounts, Person};
use serde::{Deserialize, Serialize};

use crate::config::People as Settings;
use crate::jellyfin::{Jellyfin, User};
use crate::porter::{APP, Porter};
use crate::state::State;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Link {
    /// Jellyfin's id.
    id: String,
    /// Disabled by this gate, so it may enable it again. One disabled in Jellyfin stays so.
    paused: bool,
    /// Signed-in devices this person may have.
    devices: usize,
    /// Made, but not yet limited to its libraries: nobody gets in before that.
    #[serde(default)]
    unfinished: bool,
    /// The libraries it was given last, by name.
    #[serde(default)]
    libraries: Vec<String>,
    /// The last sign-out everywhere that was followed.
    #[serde(default)]
    out_at: i64,
    /// Its name in Jellyfin, when it was there before and has another than its person.
    #[serde(default)]
    known_as: Option<String>,
}

pub struct People {
    pub cfg: Settings,
    pub porter: Arc<Porter>,
    file: PathBuf,
    links: Mutex<BTreeMap<String, Link>>,
    /// Names an account is being made for, on disk: if the answer is lost, the account is still known as ours.
    begun: PathBuf,
    /// Two first sign-ins at once must not make two accounts.
    making: tokio::sync::Mutex<()>,
    /// Jellyfin accounts the configuration gives to somebody.
    listed: Vec<String>,
    /// Who could not be linked, and why.
    not_linked: Mutex<BTreeMap<String, String>>,
}

pub enum Entry {
    /// Not one of porter's people, or not for Jellyfin: the gate goes on as without them.
    Unknown,
    Refused(&'static str),
    Welcome(User),
}

impl People {
    pub fn open(cfg: Settings, state_file: &std::path::Path, porter: Arc<Porter>, listed: Vec<String>) -> Result<Self> {
        let file = state_file.with_extension("people.json");
        Ok(People {
            porter,
            links: Mutex::new(crate::file::load(&file)?.unwrap_or_default()),
            begun: state_file.with_extension("begun.json"),
            file,
            making: tokio::sync::Mutex::default(),
            not_linked: Mutex::default(),
            listed: listed.iter().map(|n| n.to_lowercase()).collect(),
            cfg,
        })
    }

    fn link(&self, name: &str) -> Option<Link> {
        self.links.lock().ok()?.get(name).cloned()
    }

    fn save(&self, name: &str, l: Link) -> Result<()> {
        let mut m = self.links.lock().map_err(|_| anyhow::anyhow!("links lock"))?;
        let mut new = m.clone();
        new.insert(name.into(), l);
        crate::file::save(&self.file, &new)?;
        *m = new;
        Ok(())
    }

    fn has_begun(&self, name: &str) -> Result<bool> {
        let all: Option<BTreeSet<String>> = crate::file::load(&self.begun)?;
        Ok(all.is_some_and(|a| a.contains(name)))
    }

    /// Only while holding `making`.
    fn begin(&self, name: &str, yes: bool) -> Result<()> {
        let mut all: BTreeSet<String> = crate::file::load(&self.begun)?.unwrap_or_default();
        let changed = if yes { all.insert(name.into()) } else { all.remove(name) };
        if changed {
            crate::file::save(&self.begun, &all)
        } else {
            Ok(())
        }
    }

    fn may_watch(&self, p: &Person) -> bool {
        p.active && self.in_a_group(p)
    }

    /// Someone with a name and a password.
    pub async fn sign_in(
        &self,
        jf: &Jellyfin,
        state: &State,
        name: &str,
        password: &str,
        ip: std::net::IpAddr,
    ) -> Result<Entry> {
        let name = name.trim().to_lowercase();
        let person = match self.porter.person(&name).await {
            Ok(p) => p,
            // Their Jellyfin password is random: going on would only say "wrong password".
            Err(e) if self.link(&name).is_some() => return Err(e),
            Err(e) => {
                tracing::error!("asking porter: {e:#}");
                None
            }
        };
        let Some(p) = person.filter(|p| self.in_a_group(p)) else {
            // Under the old name its old password would still work, past porter.
            let links = self.links.lock().map_err(|_| anyhow::anyhow!("links lock"))?;
            return Ok(if links.values().any(|l| l.known_as.as_ref() == Some(&name)) {
                Entry::Refused("this account belongs to somebody with another name at porter")
            } else if links.contains_key(&name) {
                Entry::Refused("no longer for Jellyfin")
            } else {
                Entry::Unknown
            });
        };
        // A name Jellyfin had first stays its owner's: they go on with their Jellyfin password.
        if self.link(&p.name).is_none()
            && p.known_as.is_none()
            && !self.has_begun(&p.name)?
            && self.unlinked(jf).await?.contains(&p.name)
        {
            tracing::warn!(user = p.name, "at porter and, not linked, in Jellyfin");
            return Ok(Entry::Unknown);
        }
        // The password first: a stranger does not learn who is paused.
        if !self.porter.check(&p.name, password, ip).await? {
            return Ok(Entry::Refused("wrong password"));
        }
        self.admit(jf, state, &p.name).await
    }

    /// Someone with a session at porter.
    pub async fn known(&self, jf: &Jellyfin, state: &State, name: &str) -> Result<Entry> {
        match self.porter.person(name).await? {
            Some(p) if self.in_a_group(&p) => self.admit(jf, state, &p.name).await,
            _ => Ok(Entry::Unknown),
        }
    }

    fn in_a_group(&self, p: &Person) -> bool {
        self.cfg.groups.keys().any(|g| p.is_in(g))
    }

    async fn admit(&self, jf: &Jellyfin, state: &State, name: &str) -> Result<Entry> {
        let _one = self.making.lock().await;
        // Asked now that it is our turn: `follow` may just have ended what an older answer still allows.
        let person = self.porter.person(name).await?;
        let Some(p) = &person.filter(|p| self.may_watch(p)) else {
            return Ok(Entry::Refused("paused"));
        };
        let all = jf.users().await?;
        let guest = p.guest;
        let devices = if guest {
            self.cfg.guest_devices
        } else {
            self.cfg.devices
        };
        let mut user = match self.link(&p.name) {
            Some(l) => match all.into_iter().find(|u| u.id == l.id) {
                Some(u) => {
                    if l.unfinished && !u.policy.is_administrator {
                        self.finish(jf, p, guest, l).await?;
                    }
                    u
                }
                None => return Ok(Entry::Refused("their Jellyfin account was deleted")),
            },
            None if p.known_as.is_some() => {
                let known = p.known_as.as_deref().unwrap_or_default().to_lowercase();
                let free = self.free(&all)?;
                match all.into_iter().find(|u| u.name.to_lowercase() == known) {
                    Some(u) if free.contains(&u.name) => self.made(jf, p, guest, devices, u, false).await?,
                    _ => {
                        return Ok(Entry::Refused(
                            "the Jellyfin account chosen for them is not free, or gone",
                        ));
                    }
                }
            }
            None => match all.into_iter().find(|u| u.name.to_lowercase() == p.name) {
                // Made by us, but the answer never came.
                Some(u) if !u.policy.is_administrator && self.has_begun(&p.name)? => {
                    self.made(jf, p, guest, devices, u, false).await?
                }
                Some(_) => {
                    let why = "a Jellyfin account of that name exists and is not linked";
                    return Ok(Entry::Refused(why));
                }
                None => {
                    self.folders(jf, p).await?;
                    self.begin(&p.name, true)?;
                    let random = hex::encode(crate::random_bytes::<32>());
                    let user = match jf.create_user(&p.name, &random).await {
                        Ok(u) => u,
                        Err(e) => {
                            // Not there: whoever is given that name later is not ours.
                            if !self.unlinked(jf).await?.contains(&p.name) {
                                self.begin(&p.name, false)?;
                            }
                            return Err(e);
                        }
                    };
                    self.made(jf, p, guest, devices, user, true).await?
                }
            },
        };
        if let Some(l) = self.link(&p.name).filter(|l| l.devices != devices) {
            self.save(&p.name, Link { devices, ..l })?;
        }
        if user.policy.is_administrator {
            return Ok(Entry::Refused("a Jellyfin administrator"));
        }
        if user.policy.is_disabled {
            // Let in again before the next look at porter's people.
            let Some(l) = self.link(&p.name).filter(|l| l.paused) else {
                return Ok(Entry::Refused("disabled in Jellyfin"));
            };
            state.remove_user(&l.id);
            self.set_disabled(jf, &p.name, &l, false, p.out_at).await?;
            user.policy.is_disabled = false;
        } else if let Some(l) = self.link(&p.name).filter(|l| l.out_at < p.out_at) {
            // Now, not at the next look: that would end the sign-in that is just beginning.
            self.sign_out(jf, state, &p.name, &l, p.out_at).await?;
        }
        Ok(Entry::Welcome(user))
    }

    /// `new`: just now, so it can be taken back.
    async fn made(
        &self,
        jf: &Jellyfin,
        p: &Person,
        guest: bool,
        devices: usize,
        user: User,
        new: bool,
    ) -> Result<User> {
        let l = Link {
            id: user.id.clone(),
            paused: false,
            devices,
            unfinished: true,
            libraries: Vec::new(),
            out_at: p.out_at,
            known_as: Some(user.name.to_lowercase()).filter(|n| *n != p.name),
        };
        // Remembered before anything else can fail: the next sign-in goes on from here.
        self.save(&p.name, l.clone())?;
        self.begin(&p.name, false)?;
        if let Err(e) = self.finish(jf, p, guest, l).await {
            // Without its limits it would see every library: better no account. If that fails too,
            // it stays unfinished, and the next sign-in sets the limits before it lets anybody in.
            if new {
                jf.delete_user(&user.id).await?;
                self.unlink(&p.name)?;
            }
            return Err(e);
        }
        tracing::info!(user = p.name, guest, "made a Jellyfin account");
        Ok(user)
    }

    /// Their libraries, and nothing more; then the account counts as made.
    async fn finish(&self, jf: &Jellyfin, p: &Person, guest: bool, l: Link) -> Result<()> {
        let ids = self.folders(jf, p).await?;
        let limits = |v: &mut serde_json::Map<String, serde_json::Value>| {
            v.insert("IsAdministrator".into(), false.into());
            v.insert("EnableAllFolders".into(), false.into());
            v.insert("EnabledFolders".into(), ids.clone().into());
            v.insert("EnableContentDeletion".into(), false.into());
            v.insert("EnableContentDownloading".into(), (!guest).into());
        };
        jf.change_policy(&l.id, limits).await?;
        let libraries = self.libraries_of(p);
        self.save(
            &p.name,
            Link {
                unfinished: false,
                libraries,
                ..l
            },
        )
    }

    /// The names of those their groups open.
    fn libraries_of(&self, p: &Person) -> Vec<String> {
        let theirs = self.cfg.groups.iter().filter(|(g, _)| p.is_in(g));
        let all: BTreeSet<_> = theirs.flat_map(|(_, libraries)| libraries).collect();
        all.into_iter().cloned().collect()
    }

    /// After their groups changed, or what a group opens.
    async fn libraries(&self, jf: &Jellyfin, p: &Person) -> Result<()> {
        let libraries = self.libraries_of(p);
        let Some(l) = self.link(&p.name).filter(|l| !l.unfinished && l.libraries != libraries) else {
            return Ok(());
        };
        let ids = self.folders(jf, p).await?;
        jf.change_policy(&l.id, |v: &mut serde_json::Map<String, serde_json::Value>| {
            v.insert("EnabledFolders".into(), ids.clone().into());
        })
        .await?;
        self.save(&p.name, Link { libraries, ..l })
    }

    /// The ids of the libraries their groups open.
    async fn folders(&self, jf: &Jellyfin, p: &Person) -> Result<Vec<String>> {
        let folders = jf.libraries().await?;
        let mut ids = Vec::new();
        for want in self.libraries_of(p) {
            let id = folders.iter().find(|(n, _)| *n == want);
            ids.push(
                id.with_context(|| format!("Jellyfin has no library {want:?}"))?
                    .1
                    .clone(),
            );
        }
        Ok(ids)
    }

    fn unlink(&self, name: &str) -> Result<()> {
        let mut m = self.links.lock().map_err(|_| anyhow::anyhow!("links lock"))?;
        m.remove(name);
        crate::file::save(&self.file, &*m)
    }

    /// Jellyfin ends all of somebody's devices when it disables them. If this stops half way, the next look
    /// goes on from there.
    async fn sign_out(&self, jf: &Jellyfin, state: &State, name: &str, l: &Link, at: i64) -> Result<()> {
        state.remove_user(&l.id);
        self.set_disabled(jf, name, l, true, l.out_at).await?;
        // One that signed in between the two.
        state.remove_user(&l.id);
        self.set_disabled(jf, name, l, false, at).await
    }

    async fn set_disabled(&self, jf: &Jellyfin, name: &str, l: &Link, off: bool, out_at: i64) -> Result<()> {
        let mark = |paused| {
            self.save(
                name,
                Link {
                    paused,
                    out_at,
                    ..l.clone()
                },
            )
        };
        // Remembered first when pausing: a crash in between must not look like Jellyfin's doing.
        if off {
            mark(true)?;
        }
        jf.change_policy(&l.id, |v| {
            v.insert("IsDisabled".into(), off.into());
        })
        .await?;
        if !off {
            mark(false)?;
        }
        tracing::info!(user = name, disabled = off, "followed porter");
        Ok(())
    }

    /// Every minute: whoever was paused in porter is disabled in Jellyfin, which also
    /// ends what they have open; and the other way round.
    pub async fn follow(&self, jf: &Jellyfin, state: &State) -> Result<()> {
        let people = self.follow_links(jf, state).await?;
        // Now that they exist at porter: the account chosen for them becomes theirs.
        let waits = |p: &Person| p.known_as.is_some() && self.may_watch(p) && self.link(&p.name).is_none();
        let mut failed = BTreeMap::new();
        for p in people.into_iter().filter(waits) {
            // One that fails must not keep the others waiting.
            let why = match self.admit(jf, state, &p.name).await {
                Ok(Entry::Refused(why)) => why.to_string(),
                Ok(_) => continue,
                Err(e) => format!("{e:#}"),
            };
            failed.insert(p.name, why);
        }
        // Said when it is new, not every minute.
        if let Ok(mut told) = self.not_linked.lock() {
            for (name, why) in failed.iter().filter(|(n, w)| told.get(*n) != Some(w)) {
                tracing::warn!(user = name, "not linked: {why}");
            }
            *told = failed;
        }
        Ok(())
    }

    async fn follow_links(&self, jf: &Jellyfin, state: &State) -> Result<Vec<Person>> {
        // Before asking: somebody let in meanwhile must not be judged by an older list.
        let _one = self.making.lock().await;
        let links = self.links.lock().map(|m| m.clone()).unwrap_or_default();
        let users = jf.users().await?;
        let accounts = Accounts {
            app: APP.into(),
            free: self.free(&users)?,
            taken: links.keys().cloned().collect(),
        };
        // Nobody at all is an answer too: the last one may have been removed.
        let people = self.porter.all(Some(&accounts)).await?;
        let users: HashMap<_, _> = users.into_iter().map(|u| (u.id.clone(), u)).collect();
        for (name, l) in links {
            let Some(u) = users.get(&l.id).filter(|u| !u.policy.is_administrator) else {
                continue;
            };
            let person = people.iter().find(|p| p.name == name && self.may_watch(p));
            let (may, out_at) = (person.is_some(), person.map_or(0, |p| p.out_at));
            let done = match (may, u.policy.is_disabled) {
                (false, false) => self.set_disabled(jf, &name, &l, true, l.out_at).await,
                (true, true) if l.paused => {
                    // All ended when it was disabled, though the answer to that may have been lost.
                    state.remove_user(&l.id);
                    self.set_disabled(jf, &name, &l, false, out_at).await
                }
                // The answer to "enable" was lost: the next block is Jellyfin's own, not ours.
                (true, false) if l.paused => self.save(
                    &name,
                    Link {
                        paused: false,
                        ..l.clone()
                    },
                ),
                (true, false) if l.out_at < out_at => self.sign_out(jf, state, &name, &l, out_at).await,
                _ => Ok(()),
            };
            let done = match (done, person) {
                (Ok(()), Some(p)) => self.libraries(jf, p).await,
                (done, _) => done,
            };
            // One that fails must not keep the others in.
            if let Err(e) = done {
                tracing::error!(user = name, "following porter: {e:#}");
            }
            if !may {
                state.remove_user(&l.id);
            }
        }
        Ok(people)
    }

    /// Lower case names of Jellyfin's accounts without a link.
    pub async fn unlinked(&self, jf: &Jellyfin) -> Result<Vec<String>> {
        let users = jf.users().await?;
        let m = self.links.lock().map_err(|_| anyhow::anyhow!("links lock"))?;
        let free = |u: &&User| !m.values().any(|l| l.id == u.id);
        let names = users.iter().filter(free).map(|u| u.name.to_lowercase());
        Ok(names.collect())
    }

    /// Jellyfin's accounts, by name there, that may be given to one of porter's people.
    fn free(&self, users: &[User]) -> Result<Vec<String>> {
        let m = self.links.lock().map_err(|_| anyhow::anyhow!("links lock"))?;
        let free = users.iter().filter(|u| {
            let listed = self.listed.contains(&u.name.to_lowercase());
            !u.policy.is_administrator && !listed && !m.values().any(|l| l.id == u.id)
        });
        Ok(free.map(|u| u.name.clone()).collect())
    }

    /// How many devices this Jellyfin user may have, when they come from porter.
    pub fn devices(&self, user_id: &str) -> Option<usize> {
        let m = self.links.lock().ok()?;
        m.values().find(|l| l.id == user_id).map(|l| l.devices)
    }

    /// When they last signed out everywhere, as far as it was followed here.
    pub fn out_at(&self, name: &str) -> i64 {
        self.link(name).map_or(0, |l| l.out_at)
    }

    /// The person this Jellyfin account was made for.
    pub fn of(&self, user_id: &str) -> Option<String> {
        let m = self.links.lock().ok()?;
        m.iter().find(|(_, l)| l.id == user_id).map(|(n, _)| n.clone())
    }
}
