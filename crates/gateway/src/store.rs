//! SQLite storage. Invite and session tokens are stored only as hashes.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{bail, Result};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use sha2::{Digest, Sha256};

pub const SESSION_IDLE: Duration = Duration::from_secs(12 * 3600);
pub const SESSION_MAX: Duration = Duration::from_secs(7 * 24 * 3600);
pub const INVITE_TTL: Duration = Duration::from_secs(24 * 3600);

pub struct Store(Mutex<Connection>);

#[derive(Clone, Debug)]
pub struct User {
    pub id: i64,
    pub name: String,
    pub cert: Vec<u8>,
}

/// A protected application.
#[derive(Clone, Debug)]
pub struct App {
    pub id: i64,
    pub name: String,
    /// Public address, `https://host[:port]`.
    pub origin: String,
    /// Loopback address the gateway serves it on.
    pub listen: SocketAddr,
    /// Where the application itself listens, also loopback.
    pub upstream: SocketAddr,
}

/// A user as the admin page shows them.
#[derive(Debug)]
pub struct Member {
    pub name: String,
    pub admin: bool,
    pub apps: Vec<String>,
}

#[derive(Debug)]
pub struct Invite {
    pub name: String,
    pub admin: bool,
}

fn unix(t: SystemTime) -> i64 {
    t.duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

fn hash(token: &str) -> Vec<u8> {
    Sha256::digest(token.as_bytes()).to_vec()
}

pub fn check_name(name: &str) -> Result<()> {
    let ok = |c: char| c.is_ascii_alphanumeric() || "._-@".contains(c);
    if name.is_empty() || name.len() > 64 || !name.chars().all(ok) {
        bail!("a user name is 1 to 64 letters, digits, '.', '_', '-' or '@'");
    }
    Ok(())
}

impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        let db = Connection::open(path)?;
        // `run` and the admin commands may use the file at the same time.
        db.busy_timeout(Duration::from_secs(5))?;
        db.execute_batch(
            "PRAGMA foreign_keys = ON;
             CREATE TABLE IF NOT EXISTS settings (name TEXT PRIMARY KEY, value BLOB NOT NULL);
             CREATE TABLE IF NOT EXISTS users (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 name TEXT NOT NULL UNIQUE,
                 fingerprint TEXT NOT NULL UNIQUE,
                 cert BLOB NOT NULL,
                 admin INTEGER NOT NULL);
             CREATE TABLE IF NOT EXISTS invites (
                 token BLOB PRIMARY KEY, name TEXT NOT NULL,
                 admin INTEGER NOT NULL, expires INTEGER NOT NULL);
             CREATE TABLE IF NOT EXISTS sessions (
                 token BLOB PRIMARY KEY,
                 user INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                 created INTEGER NOT NULL, seen INTEGER NOT NULL);
             CREATE TABLE IF NOT EXISTS apps (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 name TEXT NOT NULL UNIQUE,
                 origin TEXT NOT NULL UNIQUE,
                 listen TEXT NOT NULL UNIQUE,
                 upstream TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS access (
                 user INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                 app INTEGER NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
                 PRIMARY KEY (user, app));
             -- Ends with the sign-in session it was created from.
             CREATE TABLE IF NOT EXISTS app_sessions (
                 token BLOB PRIMARY KEY,
                 app INTEGER NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
                 parent BLOB NOT NULL REFERENCES sessions(token) ON DELETE CASCADE);
             CREATE TABLE IF NOT EXISTS audit (
                 time INTEGER NOT NULL, event TEXT NOT NULL, detail TEXT NOT NULL);",
        )?;
        Ok(Store(Mutex::new(db)))
    }

    fn db(&self) -> MutexGuard<'_, Connection> {
        self.0.lock().expect("database lock")
    }

    pub fn setting(&self, name: &str) -> Result<Option<Vec<u8>>> {
        let query = "SELECT value FROM settings WHERE name = ?1";
        Ok(self
            .db()
            .query_row(query, [name], |r| r.get(0))
            .optional()?)
    }

    pub fn set_setting(&self, name: &str, value: &[u8]) -> Result<()> {
        self.db().execute(
            "INSERT OR REPLACE INTO settings VALUES (?1, ?2)",
            params![name, value],
        )?;
        Ok(())
    }

    pub fn audit(&self, event: &str, detail: &str) -> Result<()> {
        self.db().execute(
            "INSERT INTO audit VALUES (?1, ?2, ?3)",
            params![unix(SystemTime::now()), event, detail],
        )?;
        Ok(())
    }

    pub fn add_invite(&self, token: &str, name: &str, admin: bool, now: SystemTime) -> Result<()> {
        check_name(name)?;
        if self.user_named(name)?.is_some() {
            bail!("user {name} already exists");
        }
        self.db().execute(
            "INSERT INTO invites VALUES (?1, ?2, ?3, ?4)",
            params![hash(token), name, admin, unix(now + INVITE_TTL)],
        )?;
        Ok(())
    }

    pub fn invite(&self, token: &str, now: SystemTime) -> Result<Option<Invite>> {
        let query = "SELECT name, admin FROM invites WHERE token = ?1 AND expires > ?2";
        Ok(self
            .db()
            .query_row(query, params![hash(token), unix(now)], |r| {
                Ok(Invite {
                    name: r.get(0)?,
                    admin: r.get(1)?,
                })
            })
            .optional()?)
    }

    /// Consumes the invite and creates the user, or does neither.
    pub fn redeem_invite(
        &self,
        token: &str,
        fingerprint: &str,
        cert: &[u8],
        now: SystemTime,
    ) -> Result<String> {
        let mut db = self.db();
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (name, admin): (String, bool) = tx.query_row(
            "DELETE FROM invites WHERE token = ?1 AND expires > ?2 RETURNING name, admin",
            params![hash(token), unix(now)],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        tx.execute(
            "INSERT INTO users (name, fingerprint, cert, admin) VALUES (?1, ?2, ?3, ?4)",
            params![name, fingerprint, cert, admin],
        )?;
        tx.commit()?;
        Ok(name)
    }

    fn user_where(&self, column: &str, value: &str) -> Result<Option<User>> {
        let query = format!("SELECT id, name, cert FROM users WHERE {column} = ?1");
        Ok(self
            .db()
            .query_row(&query, [value], |r| {
                Ok(User {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    cert: r.get(2)?,
                })
            })
            .optional()?)
    }

    pub fn user_named(&self, name: &str) -> Result<Option<User>> {
        self.user_where("name", name)
    }

    pub fn user_by_fingerprint(&self, fingerprint: &str) -> Result<Option<User>> {
        self.user_where("fingerprint", fingerprint)
    }

    /// Removes the user and, by cascade, every session they hold.
    pub fn remove_user(&self, name: &str) -> Result<bool> {
        let db = self.db();
        db.execute("DELETE FROM invites WHERE name = ?1", [name])?;
        Ok(db.execute("DELETE FROM users WHERE name = ?1", [name])? > 0)
    }

    pub fn add_session(&self, token: &str, user: i64, now: SystemTime) -> Result<()> {
        self.db().execute(
            "INSERT INTO sessions VALUES (?1, ?2, ?3, ?3)",
            params![hash(token), user, unix(now)],
        )?;
        Ok(())
    }

    /// The signed-in user's id and name, if the session is still good.
    pub fn session(&self, token: &str, now: SystemTime) -> Result<Option<(i64, String)>> {
        let db = self.db();
        db.execute(
            "DELETE FROM sessions WHERE seen <= ?1 OR created <= ?2",
            params![unix(now - SESSION_IDLE), unix(now - SESSION_MAX)],
        )?;
        let user = db
            .query_row(
                "SELECT users.id, users.name FROM sessions JOIN users ON users.id = sessions.user
                 WHERE sessions.token = ?1",
                [hash(token)],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        if user.is_some() {
            db.execute(
                "UPDATE sessions SET seen = ?2 WHERE token = ?1",
                params![hash(token), unix(now)],
            )?;
        }
        Ok(user)
    }

    pub fn end_session(&self, token: &str) -> Result<()> {
        self.db()
            .execute("DELETE FROM sessions WHERE token = ?1", [hash(token)])?;
        Ok(())
    }
}

impl Store {
    pub fn add_app(
        &self,
        name: &str,
        origin: &str,
        listen: SocketAddr,
        upstream: SocketAddr,
    ) -> Result<()> {
        check_name(name)?;
        // Plain HTTP to the application must not leave this computer.
        if !listen.ip().is_loopback() || !upstream.ip().is_loopback() {
            bail!("listen and upstream addresses must be loopback addresses");
        }
        // Cookies ignore ports, so every site needs its own host name.
        let host_name = |o: &str| {
            let host = o.trim_start_matches("https://");
            host.split(':').next().unwrap_or(host).to_ascii_lowercase()
        };
        let auth = self.setting("origin")?.unwrap_or_default();
        let mut taken = vec![host_name(&String::from_utf8(auth)?)];
        taken.extend(self.apps()?.iter().map(|a| host_name(&a.origin)));
        if taken.contains(&host_name(origin)) {
            bail!("that host name is already in use");
        }
        self.db().execute(
            "INSERT INTO apps (name, origin, listen, upstream) VALUES (?1, ?2, ?3, ?4)",
            params![name, origin, listen.to_string(), upstream.to_string()],
        )?;
        Ok(())
    }

    pub fn apps(&self) -> Result<Vec<App>> {
        let db = self.db();
        let mut query = db.prepare("SELECT id, name, origin, listen, upstream FROM apps")?;
        let rows = query.query_map([], |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
            ))
        })?;
        rows.map(|row| {
            let (id, name, origin, listen, upstream) = row?;
            Ok(App {
                id,
                name,
                origin,
                listen: listen.parse()?,
                upstream: upstream.parse()?,
            })
        })
        .collect()
    }

    pub fn remove_app(&self, name: &str) -> Result<bool> {
        let removed = self
            .db()
            .execute("DELETE FROM apps WHERE name = ?1", [name])?;
        Ok(removed > 0)
    }

    pub fn grant(&self, user: &str, app: &str) -> Result<()> {
        let added = self.db().execute(
            "INSERT OR IGNORE INTO access
             SELECT users.id, apps.id FROM users, apps WHERE users.name = ?1 AND apps.name = ?2",
            [user, app],
        )?;
        if added == 0 && !self.has_access_by_name(user, app)? {
            bail!("no such user or application");
        }
        Ok(())
    }

    fn has_access_by_name(&self, user: &str, app: &str) -> Result<bool> {
        Ok(self.db().query_row(
            "SELECT EXISTS (SELECT 1 FROM access
             JOIN users ON users.id = access.user JOIN apps ON apps.id = access.app
             WHERE users.name = ?1 AND apps.name = ?2)",
            [user, app],
            |r| r.get(0),
        )?)
    }

    /// Takes access away and ends the user's sessions for that application.
    pub fn revoke(&self, user: &str, app: &str) -> Result<bool> {
        let mut db = self.db();
        let tx = db.transaction()?;
        tx.execute(
            "DELETE FROM app_sessions
             WHERE app = (SELECT id FROM apps WHERE name = ?2) AND parent IN
                 (SELECT token FROM sessions JOIN users ON users.id = sessions.user
                  WHERE users.name = ?1)",
            [user, app],
        )?;
        let removed = tx.execute(
            "DELETE FROM access WHERE user = (SELECT id FROM users WHERE name = ?1)
             AND app = (SELECT id FROM apps WHERE name = ?2)",
            [user, app],
        )?;
        tx.commit()?;
        Ok(removed > 0)
    }

    pub fn has_access(&self, user: i64, app: i64) -> Result<bool> {
        Ok(self.db().query_row(
            "SELECT EXISTS (SELECT 1 FROM access WHERE user = ?1 AND app = ?2)",
            [user, app],
            |r| r.get(0),
        )?)
    }

    pub fn add_app_session(&self, token: &str, app: i64, parent: &str) -> Result<()> {
        // Fails if the sign-in session has ended meanwhile.
        self.db().execute(
            "INSERT INTO app_sessions VALUES (?1, ?2, ?3)",
            params![hash(token), app, hash(parent)],
        )?;
        Ok(())
    }

    /// The user behind an application session, checking session, user,
    /// application and access together. `touch` counts it as use, which keeps
    /// the sign-in session from going idle.
    pub fn app_session(
        &self,
        token: &str,
        app: i64,
        now: SystemTime,
        touch: bool,
    ) -> Result<Option<(i64, String)>> {
        let db = self.db();
        let user: Option<(i64, String)> = db
            .query_row(
                "SELECT users.id, users.name FROM app_sessions
                 JOIN sessions ON sessions.token = app_sessions.parent
                 JOIN users ON users.id = sessions.user
                 JOIN access ON access.user = users.id AND access.app = app_sessions.app
                 WHERE app_sessions.token = ?1 AND app_sessions.app = ?2
                   AND sessions.seen > ?3 AND sessions.created > ?4",
                params![
                    hash(token),
                    app,
                    unix(now - SESSION_IDLE),
                    unix(now - SESSION_MAX)
                ],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        if touch && user.is_some() {
            // At most one write a minute for a busy session.
            db.execute(
                "UPDATE sessions SET seen = ?2 WHERE seen < ?3 AND token =
                     (SELECT parent FROM app_sessions WHERE token = ?1)",
                params![hash(token), unix(now), unix(now - Duration::from_secs(60))],
            )?;
        }
        Ok(user)
    }
}

impl Store {
    pub fn is_admin(&self, user: i64) -> Result<bool> {
        let query = "SELECT admin FROM users WHERE id = ?1";
        let admin = self
            .db()
            .query_row(query, [user], |r| r.get(0))
            .optional()?;
        Ok(admin.unwrap_or(false))
    }

    /// Whether the session began, by signature, after `since`.
    pub fn signed_in_since(&self, token: &str, since: SystemTime) -> Result<bool> {
        Ok(self.db().query_row(
            "SELECT EXISTS (SELECT 1 FROM sessions WHERE token = ?1 AND created > ?2)",
            params![hash(token), unix(since)],
            |r| r.get(0),
        )?)
    }

    pub fn users(&self) -> Result<Vec<Member>> {
        let db = self.db();
        let mut apps = db.prepare(
            "SELECT apps.name FROM access JOIN apps ON apps.id = access.app
             WHERE access.user = ?1 ORDER BY apps.name",
        )?;
        let mut users = db.prepare("SELECT id, name, admin FROM users ORDER BY name")?;
        let rows = users.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get(1)?, r.get(2)?)))?;
        rows.map(|row| {
            let (id, name, admin) = row?;
            let names = apps.query_map([id], |r| r.get(0))?;
            Ok(Member {
                name,
                admin,
                apps: names.collect::<rusqlite::Result<_>>()?,
            })
        })
        .collect()
    }

    /// Newest first: time, event, detail.
    pub fn recent_audit(&self, limit: u32) -> Result<Vec<(i64, String, String)>> {
        let db = self.db();
        let mut query =
            db.prepare("SELECT time, event, detail FROM audit ORDER BY rowid DESC LIMIT ?1")?;
        let rows = query.query_map([limit], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store_with_user() -> (Store, SystemTime) {
        let store = Store::open(Path::new(":memory:")).unwrap();
        let now = SystemTime::now();
        store.add_invite("invite", "alice", false, now).unwrap();
        store.redeem_invite("invite", "AA", b"cert", now).unwrap();
        (store, now)
    }

    #[test]
    fn an_invite_works_once_and_expires() {
        let (store, now) = store_with_user();
        assert!(store.redeem_invite("invite", "BB", b"c", now).is_err());
        store.add_invite("late", "bob", false, now).unwrap();
        assert!(store.invite("late", now + INVITE_TTL).unwrap().is_none());
        assert!(store
            .redeem_invite("late", "BB", b"c", now + INVITE_TTL)
            .is_err());
    }

    #[test]
    fn sessions_end_when_idle_too_old_or_the_user_is_removed() {
        let (store, now) = store_with_user();
        let id = store.user_named("alice").unwrap().unwrap().id;
        let hour = Duration::from_secs(3600);

        store.add_session("idle", id, now).unwrap();
        assert!(store.session("idle", now + hour).unwrap().is_some());
        assert!(store.session("idle", now + 14 * hour).unwrap().is_none());

        store.add_session("busy", id, now).unwrap();
        for step in 1..17 {
            assert!(store
                .session("busy", now + step * 10 * hour)
                .unwrap()
                .is_some());
        }
        assert!(store.session("busy", now + SESSION_MAX).unwrap().is_none());

        store.add_session("removed", id, now).unwrap();
        assert!(store.remove_user("alice").unwrap());
        assert!(store.session("removed", now).unwrap().is_none());
    }
}
