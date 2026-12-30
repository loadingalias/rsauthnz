//! A bounded pool of the connections to one database, which each store of a server shares.

use core::fmt;
use core::future::poll_fn;
use core::mem::{self, DropGuard};
use core::num::NonZeroUsize;
use core::ops::{Deref, DerefMut};
use core::pin::pin;
use core::task::{Poll, Waker};
use core::time::Duration;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use rsnetwork::bind::Transport;
use rsnetwork::time::Instant;
use rsnetwork::tls;

use crate::{Client, Error};

/// The time after which an idle connection does not serve again. A firewall or a NAT gateway drops an idle connection
/// with no sign, some after 4 minutes.
const IDLE_TIME_MAX: Duration = Duration::from_secs(180);

/// The maker of the connections of a [`Pool`]: the server, the options, and the runtime binding.
pub trait Connect: Send + Sync + 'static {
    /// The transport of the runtime binding.
    type Transport: Transport<Connection = tls::Stream>;

    /// A new connection.
    fn connect(&self) -> impl Future<Output = Result<Client<Self::Transport>, Error>> + Send;
}

/// A bounded pool of the connections to one database. At most `max` connections are open. [`Pool::get`] gives an
/// idle connection, opens a new one under the bound, or waits until a connection returns. A connection returns at the
/// drop of its [`Pooled`]. A connection that the server closed leaves the pool, and so does one that was idle for
/// 3 minutes. After a call that finds its connection closed ([`Client::closed`]), each idle connection leaves too, so a
/// server that is gone fails few calls.
pub struct Pool<C: Connect> {
    connect: C,
    max: NonZeroUsize,
    state: Mutex<State<C::Transport>>,
}

struct State<B: Transport<Connection = tls::Stream>> {
    /// Each idle connection, with the time of its return.
    idle: Vec<(Client<B>, Instant)>,
    open: usize,
    /// The waker of each waiting call, by the number of the call.
    waiting: BTreeMap<u64, Waker>,
    /// The number of the last call that waited.
    waited: u64,
}

impl<C: Connect> Pool<C> {
    /// A pool of at most `max` connections that `connect` opens.
    #[must_use]
    pub fn new(connect: C, max: NonZeroUsize) -> Arc<Self> {
        let state = State {
            idle: Vec::new(),
            open: 0,
            waiting: BTreeMap::new(),
            waited: 0,
        };
        Arc::new(Self {
            connect,
            max,
            state: Mutex::new(state),
        })
    }

    /// An idle connection, or a new one under the bound. At the bound, it waits until a connection returns. A dropped call
    /// leaves nothing in the pool.
    ///
    /// # Errors
    ///
    /// Each error of [`Connect::connect`].
    pub async fn get(self: &Arc<Self>) -> Result<Pooled<C>, Error> {
        // The number of this call, when it waits. The end of the call takes its waker out of the pool.
        let mut number = DropGuard::new(None, |number| {
            if let Some(number) = number {
                self.lock().waiting.remove(&number);
            }
        });
        let client = poll_fn(|context| {
            let mut state = self.lock();
            let now = C::Transport::now();
            while let Some((mut client, since)) = state.idle.pop() {
                let fresh = now.duration_since(since).is_ok_and(|idle| idle < IDLE_TIME_MAX);
                if fresh && client.alive(context) {
                    return Poll::Ready(Some(client));
                }
                state.open -= 1;
                // One poll sends the Terminate message, so the server logs no lost connection.
                drop(pin!(client.close()).poll(context));
            }
            if state.open < self.max.get() {
                state.open += 1;
                return Poll::Ready(None);
            }
            let number = *number.get_or_insert_with(|| {
                state.waited += 1;
                state.waited
            });
            state.waiting.insert(number, context.waker().clone());
            Poll::Pending
        })
        .await;
        // From here, the drop of `pooled` frees the place: after an error, and when the call drops.
        let mut pooled = Pooled {
            pool: Arc::clone(self),
            client,
        };
        if pooled.client.is_none() {
            // The future of a new connection has 15 KiB. In an allocation of its own, it adds nothing to the future of
            // each call that finds an idle connection.
            pooled.client = Some(Box::pin(self.connect.connect()).await?);
        }
        Ok(pooled)
    }

    /// Returns `client` to the pool, or frees its place for `None` and a closed client. Each waiting call polls again,
    /// so a waiting call that dropped loses no connection.
    fn give(&self, client: Option<Client<C::Transport>>) {
        let mut state = self.lock();
        match client {
            Some(client) if client.closed() => {
                // A server that is gone closes no connection, so the idle ones would fail too.
                state.open -= 1 + state.idle.len();
                state.idle.clear();
            }
            Some(client) => state.idle.push((client, C::Transport::now())),
            None => state.open -= 1,
        }
        mem::take(&mut state.waiting).into_values().for_each(Waker::wake);
    }

    fn lock(&self) -> MutexGuard<'_, State<C::Transport>> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl<C: Connect> fmt::Debug for Pool<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = self.lock();
        let (open, idle) = (state.open, state.idle.len());
        f.debug_struct("Pool")
            .field("max", &self.max)
            .field("open", &open)
            .field("idle", &idle)
            .finish()
    }
}

/// A connection of a [`Pool`], which returns to it at the drop.
pub struct Pooled<C: Connect> {
    pool: Arc<Pool<C>>,
    client: Option<Client<C::Transport>>,
}

impl<C: Connect> fmt::Debug for Pooled<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pooled").finish_non_exhaustive()
    }
}

impl<C: Connect> Deref for Pooled<C> {
    type Target = Client<C::Transport>;

    fn deref(&self) -> &Self::Target {
        self.client
            .as_ref()
            .expect("a pooled connection holds its client until its drop")
    }
}

impl<C: Connect> DerefMut for Pooled<C> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.client
            .as_mut()
            .expect("a pooled connection holds its client until its drop")
    }
}

impl<C: Connect> Drop for Pooled<C> {
    fn drop(&mut self) {
        self.pool.give(self.client.take());
    }
}
