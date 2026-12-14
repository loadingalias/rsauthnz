//! A bounded pool of the connections to one database, which each store of a server shares.

use core::fmt;
use core::future::poll_fn;
use core::num::NonZeroUsize;
use core::ops::{Deref, DerefMut};
use core::task::{Poll, Waker};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use rsnetwork::bind::Transport;
use rsnetwork::tls;

use crate::{Client, Error};

/// The maker of the connections of a [`Pool`]: the server, the options, and the runtime binding.
pub trait Connect: Send + Sync + 'static {
    /// The transport of the runtime binding.
    type Transport: Transport<Connection = tls::Stream>;

    /// A new connection.
    fn connect(&self) -> impl Future<Output = Result<Client<Self::Transport>, Error>> + Send;
}

/// A bounded pool of the connections to one database. At most `max` connections are open. [`Pool::get`] gives an
/// idle connection, opens a new one under the bound, or waits until a connection returns. A connection returns at the
/// drop of its [`Pooled`], and a closed connection ([`Client::closed`]) leaves the pool.
pub struct Pool<C: Connect> {
    connect: C,
    max: NonZeroUsize,
    state: Mutex<State<C::Transport>>,
}

struct State<B: Transport<Connection = tls::Stream>> {
    idle: Vec<Client<B>>,
    open: usize,
    waiting: Vec<Waker>,
}

impl<C: Connect> Pool<C> {
    /// A pool of at most `max` connections that `connect` opens.
    #[must_use]
    pub fn new(connect: C, max: NonZeroUsize) -> Arc<Self> {
        let state = State {
            idle: Vec::new(),
            open: 0,
            waiting: Vec::new(),
        };
        Arc::new(Self {
            connect,
            max,
            state: Mutex::new(state),
        })
    }

    /// An idle connection, or a new one under the bound. At the bound, it waits until a connection returns.
    ///
    /// # Errors
    ///
    /// Each error of [`Connect::connect`].
    pub async fn get(self: &Arc<Self>) -> Result<Pooled<C>, Error> {
        let idle = poll_fn(|context| {
            let mut state = self.lock();
            if let Some(client) = state.idle.pop() {
                return Poll::Ready(Some(client));
            }
            if state.open < self.max.get() {
                state.open += 1;
                return Poll::Ready(None);
            }
            if !state.waiting.iter().any(|waker| waker.will_wake(context.waker())) {
                state.waiting.push(context.waker().clone());
            }
            Poll::Pending
        })
        .await;
        let client = match idle {
            Some(client) => client,
            None => self.connect.connect().await.inspect_err(|_| self.give(None))?,
        };
        Ok(Pooled {
            pool: Arc::clone(self),
            client: Some(client),
        })
    }

    /// Returns `client` to the pool, or frees its place for `None` and a closed client. Each waiting call polls again,
    /// so a waiting call that dropped loses no connection.
    fn give(&self, client: Option<Client<C::Transport>>) {
        let mut state = self.lock();
        match client.filter(|client| !client.closed()) {
            Some(client) => state.idle.push(client),
            None => state.open -= 1,
        }
        state.waiting.drain(..).for_each(Waker::wake);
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
