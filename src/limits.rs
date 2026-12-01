//! Keeping strangers from using up the server. Anyone who can reach the port can
//! open connections without a key, so how many there are and how long they may
//! say nothing is bounded.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::Notify;

/// Bounds on HTTPS connections. Live-update sockets leave these bounds once they
/// are accepted (they need a device token, and each vault has its own cap).
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Connections at once, from everyone.
    pub total: usize,
    /// Connections at once from one address. A household behind one address
    /// (or Docker's proxy) has at most a few dozen devices.
    pub per_address: usize,
    /// For the TLS handshake.
    pub handshake: Duration,
    /// For a connection to send its first request, and for each request's headers.
    pub first_request: Duration,
    /// For an open connection with no request in progress.
    pub idle: Duration,
    /// Vaults (mailboxes, shared collections included) this server keeps.
    /// Only someone with the admin key can make one, but every joined device
    /// has that key, so a stolen device could otherwise fill the disk.
    pub mailboxes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            total: 512,
            per_address: 64,
            handshake: Duration::from_secs(20),
            first_request: Duration::from_secs(20),
            idle: Duration::from_secs(120),
            mailboxes: 1000,
        }
    }
}

/// The address a limit counts by: an IPv4 address, or for IPv6 its /64
/// network, since one computer usually has a whole /64 to pick addresses from.
pub fn group(address: IpAddr) -> IpAddr {
    match address.to_canonical() {
        IpAddr::V6(v6) => {
            let mut o = v6.octets();
            o[8..].fill(0);
            IpAddr::from(o)
        }
        v4 => v4,
    }
}

/// One open connection, as the gate sees it.
struct Entry {
    group: IpAddr,
    opened: Instant,
    /// Set once the connection made a request with a valid device token or
    /// admin key. Such connections are never pushed out for a newcomer.
    trusted: Arc<AtomicBool>,
    /// Told when the connection must make room.
    close: Arc<Notify>,
}

#[derive(Default)]
struct Counts {
    next: u64,
    open: HashMap<u64, Entry>,
    by_group: HashMap<IpAddr, usize>,
}

impl Counts {
    fn forget(&mut self, id: u64) {
        if let Some(e) = self.open.remove(&id)
            && let Some(n) = self.by_group.get_mut(&e.group)
        {
            *n -= 1;
            if *n == 0 {
                self.by_group.remove(&e.group);
            }
        }
    }

    /// Closes the longest-open connection that never proved it belongs here
    /// (from `group` only, when given). False if there is none.
    fn push_out(&mut self, group: Option<IpAddr>) -> bool {
        let oldest = self
            .open
            .iter()
            .filter(|(_, e)| !e.trusted.load(Ordering::Relaxed))
            .filter(|(_, e)| group.is_none_or(|g| e.group == g))
            .min_by_key(|(id, e)| (e.opened, **id))
            .map(|(id, _)| *id);
        let Some(id) = oldest else { return false };
        if let Some(e) = self.open.get(&id) {
            e.close.notify_one();
        }
        self.forget(id);
        true
    }
}

/// Who is connected right now.
///
/// When the server or one address is full, a newcomer takes the place of the
/// oldest connection that has not yet shown a device token or the admin key.
/// So someone who opens hundreds of connections and says nothing cannot lock
/// real devices out: each new connection pushes out one of theirs.
#[derive(Clone)]
pub struct Gate {
    limits: Limits,
    counts: Arc<Mutex<Counts>>,
}

/// A place taken by one connection; dropping it frees the place.
pub struct Place {
    id: u64,
    counts: Arc<Mutex<Counts>>,
    /// Mark the connection as one that belongs here.
    pub trusted: Arc<AtomicBool>,
    /// Notified when the connection was pushed out for a newcomer.
    pub close: Arc<Notify>,
}

impl Gate {
    pub fn new(limits: Limits) -> Gate {
        Gate {
            limits,
            counts: Arc::default(),
        }
    }

    /// A place for a connection from `address`, or None when every place is
    /// held by a trusted connection.
    pub fn enter(&self, address: IpAddr) -> Option<Place> {
        let group = group(address);
        let mut c = self.counts.lock().unwrap_or_else(|e| e.into_inner());
        if c.by_group.get(&group).copied().unwrap_or(0) >= self.limits.per_address
            && !c.push_out(Some(group))
        {
            return None;
        }
        if c.open.len() >= self.limits.total && !c.push_out(None) {
            return None;
        }
        let id = c.next;
        c.next += 1;
        let trusted = Arc::new(AtomicBool::new(false));
        let close = Arc::new(Notify::new());
        c.open.insert(
            id,
            Entry {
                group,
                opened: Instant::now(),
                trusted: trusted.clone(),
                close: close.clone(),
            },
        );
        *c.by_group.entry(group).or_default() += 1;
        Some(Place {
            id,
            counts: self.counts.clone(),
            trusted,
            close,
        })
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut c = self.counts.lock().unwrap_or_else(|e| e.into_inner());
        c.forget(self.id);
    }
}

#[derive(Debug)]
struct State {
    in_progress: usize,
    served: bool,
    since: Instant,
}

/// What one connection is doing, to tell when it has been quiet too long.
#[derive(Clone, Debug)]
pub struct Activity(Arc<Mutex<State>>);

impl Default for Activity {
    fn default() -> Self {
        Activity(Arc::new(Mutex::new(State {
            in_progress: 0,
            served: false,
            since: Instant::now(),
        })))
    }
}

/// A request being answered; dropping it (done or abandoned) ends it.
pub struct Busy(Activity);

impl Activity {
    pub fn request(&self) -> Busy {
        let mut s = self.0.lock().unwrap_or_else(|e| e.into_inner());
        s.in_progress += 1;
        s.served = true;
        Busy(self.clone())
    }

    /// True when nothing is being answered and the quiet has lasted too long.
    pub fn expired(&self, limits: &Limits) -> bool {
        let s = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let allowed = if s.served {
            limits.idle
        } else {
            limits.first_request
        };
        s.in_progress == 0 && s.since.elapsed() >= allowed
    }
}

impl Drop for Busy {
    fn drop(&mut self) {
        let mut s = self.0.0.lock().unwrap_or_else(|e| e.into_inner());
        s.in_progress = s.in_progress.saturating_sub(1);
        s.since = Instant::now();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(n: u8) -> IpAddr {
        IpAddr::from([10, 0, 0, n])
    }

    #[test]
    fn newcomers_push_out_the_oldest_untrusted_and_trusted_ones_stay() {
        let g = Gate::new(Limits {
            total: 3,
            per_address: 2,
            ..Limits::default()
        });
        let a = g.enter(ip(1)).unwrap();
        let b = g.enter(ip(1)).unwrap();
        // One address is full: its oldest untrusted connection makes room.
        let c = g.enter(ip(1)).unwrap();
        assert!(
            !g.counts.lock().unwrap().open.contains_key(&a.id),
            "a was pushed out"
        );
        assert_eq!(g.counts.lock().unwrap().by_group[&ip(1)], 2);
        let e = g.enter(ip(2)).unwrap();
        // The server is full: the oldest untrusted anywhere goes (e, as b and
        // c have shown a token).
        b.trusted.store(true, Ordering::Relaxed);
        c.trusted.store(true, Ordering::Relaxed);
        let f = g.enter(ip(3)).unwrap();
        assert!(
            !g.counts.lock().unwrap().open.contains_key(&e.id),
            "e was pushed out"
        );
        assert_eq!(g.counts.lock().unwrap().open.len(), 3);
        f.trusted.store(true, Ordering::Relaxed);
        // Every place is trusted: newcomers are turned away.
        assert!(g.enter(ip(4)).is_none());
        drop(a); // already pushed out: must not free a second place
        drop(e);
        assert!(g.enter(ip(4)).is_none());
        drop(f);
        assert!(g.enter(ip(4)).is_some(), "a freed place is used again");
    }

    #[test]
    fn ipv6_counts_by_network() {
        let a: IpAddr = "2001:db8:1:2::1".parse().unwrap();
        let b: IpAddr = "2001:db8:1:2:ffff::9".parse().unwrap();
        let other: IpAddr = "2001:db8:1:3::1".parse().unwrap();
        assert_eq!(group(a), group(b));
        assert_ne!(group(a), group(other));
        let mapped: IpAddr = "::ffff:192.0.2.7".parse().unwrap();
        assert_eq!(group(mapped), IpAddr::from([192, 0, 2, 7]));
    }

    #[test]
    fn silence_expires_but_work_in_progress_does_not() {
        let limits = Limits {
            first_request: Duration::ZERO,
            idle: Duration::from_secs(3600),
            ..Limits::default()
        };
        let a = Activity::default();
        assert!(a.expired(&limits), "never asked for anything");
        let busy = a.request();
        assert!(!a.expired(&limits), "being answered");
        drop(busy);
        assert!(!a.expired(&limits), "now the longer idle time applies");
        let strict = Limits {
            idle: Duration::ZERO,
            ..limits
        };
        assert!(a.expired(&strict));
    }
}
