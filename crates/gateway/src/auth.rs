//! Enrollment and sign-in. Challenges and one-time codes live in memory: they
//! last two minutes or less, so a restart only means trying again.

use std::collections::HashMap;
use std::hash::Hash;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime};

use anyhow::{anyhow, bail, Result};
use pgp_gateway_protocol::{
    check_public_cert, generate_key, issue_challenge, GatewayKey, Pending, Response,
};
use sequoia_openpgp as openpgp;

use openpgp::crypto::Password;
use openpgp::parse::Parse;
use openpgp::serialize::SerializeInto;
use openpgp::Cert;

use crate::store::{Store, User};

pub const CODE_TTL: Duration = Duration::from_secs(60);
const MAX_PENDING: usize = 1000;
/// Unauthenticated requests allowed per client per minute.
const PER_CLIENT: u32 = 30;

enum Purpose {
    Login(User),
    Enroll {
        token: String,
        cert: Box<Cert>,
    },
    /// Issued for an unknown fingerprint; can never succeed.
    Decoy,
}

struct Waiting {
    pending: Pending,
    purpose: Purpose,
    since: Instant,
}

/// A one-time code taking a sign-in session to one application.
struct AppCode {
    app: i64,
    user: i64,
    session: String,
    /// Matches a cookie on the application's domain, so only the browser that
    /// started the visit can finish it.
    state: String,
    path: String,
    since: Instant,
}

#[derive(Default)]
struct Memory {
    app_codes: HashMap<String, AppCode>,
    challenges: HashMap<[u8; 16], Waiting>,
    codes: HashMap<String, (User, Instant)>,
    clients: HashMap<String, (Instant, u32)>,
}

pub struct Auth {
    pub store: Store,
    pub origin: String,
    /// Armored public certificate that clients pin.
    pub public_key: Vec<u8>,
    key: GatewayKey,
    decoy: Cert,
    memory: Mutex<Memory>,
}

/// One IPv6 customer usually holds a whole /64, so it counts as one client.
fn client_key(client: &str) -> String {
    match client.parse() {
        Ok(IpAddr::V6(address)) => {
            let network = u128::from(address) & !u128::from(u64::MAX);
            Ipv6Addr::from(network).to_string()
        }
        _ => client.to_string(),
    }
}

/// Makes room for one more entry by dropping the oldest. Refusing instead would
/// let whoever fills the table lock everyone else out.
fn make_room<K: Clone + Eq + Hash, V>(map: &mut HashMap<K, V>, age: impl Fn(&V) -> Instant) {
    if map.len() >= MAX_PENDING {
        let oldest = map
            .iter()
            .min_by_key(|(_, v)| age(v))
            .map(|(k, _)| k.clone());
        if let Some(oldest) = oldest {
            map.remove(&oldest);
        }
    }
}

/// 32 random bytes in hex.
pub fn new_token() -> Result<String> {
    let mut bytes = [0u8; 32];
    openpgp::crypto::random(&mut bytes)?;
    Ok(openpgp::fmt::hex::encode(bytes))
}

fn public_part(cert: &Cert) -> Result<Cert> {
    Cert::from_bytes(&cert.armored().to_vec()?)
}

impl Auth {
    /// Creates the gateway key. `password` protects it on disk.
    pub fn setup(store: &Store, origin: &str, password: &Password) -> Result<String> {
        if store.setting("key")?.is_some() {
            bail!("already set up");
        }
        let key = generate_key("pgp-gateway", password)?;
        store.set_setting("origin", origin.as_bytes())?;
        store.set_setting("key", &key.as_tsk().armored().to_vec()?)?;
        Ok(key.fingerprint().to_hex())
    }

    pub fn load(store: Store, password: &Password) -> Result<Self> {
        let setting = |name: &str| {
            store
                .setting(name)?
                .ok_or_else(|| anyhow!("not set up; run `pgp-gateway setup` first"))
        };
        let origin = String::from_utf8(setting("origin")?)?;
        let cert = Cert::from_bytes(&setting("key")?)?;
        let key = GatewayKey::unlock(&cert, password)?;
        let public_key = cert.armored().to_vec()?;
        let decoy = public_part(&generate_key("decoy", &Password::from(new_token()?))?)?;
        Ok(Auth {
            store,
            origin,
            public_key,
            key,
            decoy,
            memory: Mutex::new(Memory::default()),
        })
    }

    pub fn allow(&self, client: &str) -> bool {
        let mut memory = self.memory.lock().expect("lock");
        let minute = Duration::from_secs(60);
        if memory.clients.len() >= 10_000 {
            memory
                .clients
                .retain(|_, (start, _)| start.elapsed() < minute);
            // Forget the counts rather than turn every newcomer away.
            if memory.clients.len() >= 10_000 {
                memory.clients.clear();
            }
        }
        let entry = memory
            .clients
            .entry(client_key(client))
            .or_insert((Instant::now(), 0));
        if entry.0.elapsed() >= minute {
            *entry = (Instant::now(), 0);
        }
        entry.1 += 1;
        entry.1 <= PER_CLIENT
    }

    fn challenge(&self, cert: &Cert, purpose: Purpose) -> Result<Vec<u8>> {
        let (message, pending) = issue_challenge(&self.key, cert, &self.origin, SystemTime::now())?;
        let mut memory = self.memory.lock().expect("lock");
        memory
            .challenges
            .retain(|_, w| w.since.elapsed() < pgp_gateway_protocol::CHALLENGE_TTL);
        make_room(&mut memory.challenges, |w| w.since);
        let waiting = Waiting {
            purpose,
            since: Instant::now(),
            pending,
        };
        memory.challenges.insert(waiting.pending.id(), waiting);
        Ok(message)
    }

    /// Removes the challenge, so each one gets a single attempt.
    fn take(&self, response: &Response) -> Result<Waiting> {
        self.memory
            .lock()
            .expect("lock")
            .challenges
            .remove(&response.id)
            .ok_or_else(|| anyhow!("unknown or already used challenge"))
    }

    pub fn start_login(&self, fingerprint: &str) -> Result<Vec<u8>> {
        match self.store.user_by_fingerprint(fingerprint)? {
            Some(user) => {
                let cert = Cert::from_bytes(&user.cert)?;
                self.challenge(&cert, Purpose::Login(user))
            }
            None => self.challenge(&self.decoy, Purpose::Decoy),
        }
    }

    /// Returns a one-time code that the browser exchanges for a session.
    pub fn finish_login(&self, response: &[u8]) -> Result<String> {
        let response = Response::decode(response)?;
        let Waiting {
            pending, purpose, ..
        } = self.take(&response)?;
        let Purpose::Login(user) = purpose else {
            bail!("sign-in failed");
        };
        let cert = Cert::from_bytes(&user.cert)?;
        if let Err(e) = pending.verify(&response, &cert, SystemTime::now()) {
            self.store.audit("login-failed", &user.name)?;
            return Err(e);
        }
        self.store.audit("login", &user.name)?;
        let code = new_token()?;
        let mut memory = self.memory.lock().expect("lock");
        memory.codes.retain(|_, (_, at)| at.elapsed() < CODE_TTL);
        memory.codes.insert(code.clone(), (user, Instant::now()));
        Ok(code)
    }

    /// The account a code would sign in to, without using it up.
    pub fn peek_code(&self, code: &str) -> Option<String> {
        let memory = self.memory.lock().expect("lock");
        let (user, at) = memory.codes.get(code)?;
        (at.elapsed() < CODE_TTL).then(|| user.name.clone())
    }

    /// Uses up the code and returns a new session token.
    pub fn redeem_code(&self, code: &str) -> Result<String> {
        let entry = self.memory.lock().expect("lock").codes.remove(code);
        let Some((user, at)) = entry else {
            bail!("unknown or already used code");
        };
        if at.elapsed() >= CODE_TTL {
            bail!("code has expired");
        }
        let token = new_token()?;
        // Fails if the user was removed since signing in.
        self.store.add_session(&token, user.id, SystemTime::now())?;
        Ok(token)
    }

    /// For a browser already signed in here. The caller has checked access.
    pub fn app_code(
        &self,
        app: i64,
        user: i64,
        session: &str,
        state: &str,
        path: &str,
    ) -> Result<String> {
        let code = new_token()?;
        let mut memory = self.memory.lock().expect("lock");
        memory.app_codes.retain(|_, c| c.since.elapsed() < CODE_TTL);
        make_room(&mut memory.app_codes, |c| c.since);
        let entry = AppCode {
            app,
            user,
            session: session.to_string(),
            state: state.to_string(),
            path: path.to_string(),
            since: Instant::now(),
        };
        memory.app_codes.insert(code.clone(), entry);
        Ok(code)
    }

    /// Uses up the code. Returns the application session token and the path the
    /// visitor was after.
    pub fn redeem_app_code(&self, code: &str, app: i64, state: &str) -> Result<(String, String)> {
        let entry = self.memory.lock().expect("lock").app_codes.remove(code);
        let Some(entry) = entry else {
            bail!("unknown or already used code");
        };
        if entry.since.elapsed() >= CODE_TTL || entry.app != app || entry.state != state {
            bail!("code is not valid here");
        }
        if !self.store.has_access(entry.user, app)? {
            bail!("no access");
        }
        let token = new_token()?;
        self.store.add_app_session(&token, app, &entry.session)?;
        Ok((token, entry.path))
    }

    pub fn start_enrollment(&self, token: &str, cert: &[u8]) -> Result<Vec<u8>> {
        if self.store.invite(token, SystemTime::now())?.is_none() {
            bail!("unknown or expired invite");
        }
        let cert = Cert::from_bytes(cert)?;
        check_public_cert(&cert)?;
        let purpose = Purpose::Enroll {
            token: token.to_string(),
            cert: Box::new(cert.clone()),
        };
        self.challenge(&cert, purpose)
    }

    /// Registers the key once its owner has answered the challenge.
    pub fn finish_enrollment(&self, response: &[u8]) -> Result<String> {
        let response = Response::decode(response)?;
        let Waiting {
            pending, purpose, ..
        } = self.take(&response)?;
        let Purpose::Enroll { token, cert } = purpose else {
            bail!("enrollment failed");
        };
        pending.verify(&response, &cert, SystemTime::now())?;
        let name = self.store.redeem_invite(
            &token,
            &cert.fingerprint().to_hex(),
            &cert.armored().to_vec()?,
            SystemTime::now(),
        )?;
        self.store.audit("enrolled", &name)?;
        Ok(name)
    }
}
