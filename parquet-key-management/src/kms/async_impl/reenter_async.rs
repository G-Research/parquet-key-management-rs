use std::future::Future;

/// Trait for re-entering an async context from a sync context
pub trait ReenterAsync: Clone + Send + Sync + 'static {
    fn reenter<F: Future>(&self, f: F) -> F::Output;

    /// Run a function that blocks the current thread until another request has finished
    /// a call made with [`reenter`](ReenterAsync::reenter), and return its result.
    ///
    /// Concurrent requests for the same KMS client or key share one call to the KMS,
    /// so all but one of them wait here. Override this if that call can only complete
    /// while the runtime has a thread that isn't blocked, to let the runtime know that
    /// this thread is about to block. Implementations must call `wait` exactly once,
    /// on the current thread. The default implementation only calls `wait`.
    fn wait_blocking<T>(&self, wait: impl FnOnce() -> T) -> T {
        wait()
    }
}

/// [`ReenterAsync`] implementation for [`async-std`](async_std) runtime
#[cfg(feature = "async-std")]
#[derive(Clone)]
pub(crate) struct AsyncStdReenterAsync;

#[cfg(feature = "async-std")]
impl ReenterAsync for AsyncStdReenterAsync {
    fn reenter<F: Future>(&self, f: F) -> F::Output {
        async_std::task::block_on(f)
    }
}

/// [`ReenterAsync`] implementation for [`smol`] runtime
#[cfg(feature = "smol")]
#[derive(Clone)]
pub(crate) struct SmolReenterAsync;

#[cfg(feature = "smol")]
impl ReenterAsync for SmolReenterAsync {
    fn reenter<F: Future>(&self, f: F) -> F::Output {
        smol::block_on(f)
    }
}

/// [`ReenterAsync`] implementation for [`tokio`] runtime
/// This implementation will panic if called outside of a Tokio runtime context or if the runtime
/// is not multi-threaded.
///
/// Each request that is calling the KMS, or waiting for another request to do so, occupies
/// a thread for the duration of the call, and these threads count towards the runtime's limit
/// of worker threads plus
/// [`max_blocking_threads`](tokio::runtime::Builder::max_blocking_threads).
/// If more requests than this are in progress at once, the runtime can't start a thread
/// to take over from a blocked worker, and the requests deadlock if the KMS calls need
/// the runtime to complete.
#[cfg(feature = "tokio")]
#[derive(Clone)]
pub(crate) struct TokioReenterAsync;

#[cfg(feature = "tokio")]
impl ReenterAsync for TokioReenterAsync {
    fn reenter<F: Future>(&self, f: F) -> F::Output {
        tokio::task::block_in_place(|| tokio::runtime::Handle::current().block_on(f))
    }

    /// The call being waited for needs a worker of the runtime to complete,
    /// so a worker thread gives up its worker for the duration of the wait.
    fn wait_blocking<T>(&self, wait: impl FnOnce() -> T) -> T {
        tokio::task::block_in_place(wait)
    }
}
