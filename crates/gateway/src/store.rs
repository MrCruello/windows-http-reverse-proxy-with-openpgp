//! SQLite storage. Invite and session tokens are stored only as hashes.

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

    /// The signed-in user's name, if the session is still good.
    pub fn session(&self, token: &str, now: SystemTime) -> Result<Option<String>> {
        let db = self.db();
        db.execute(
            "DELETE FROM sessions WHERE seen <= ?1 OR created <= ?2",
            params![unix(now - SESSION_IDLE), unix(now - SESSION_MAX)],
        )?;
        let name = db
            .query_row(
                "SELECT users.name FROM sessions JOIN users ON users.id = sessions.user
                 WHERE sessions.token = ?1",
                [hash(token)],
                |r| r.get(0),
            )
            .optional()?;
        if name.is_some() {
            db.execute(
                "UPDATE sessions SET seen = ?2 WHERE token = ?1",
                params![hash(token), unix(now)],
            )?;
        }
        Ok(name)
    }

    pub fn end_session(&self, token: &str) -> Result<()> {
        self.db()
            .execute("DELETE FROM sessions WHERE token = ?1", [hash(token)])?;
        Ok(())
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
