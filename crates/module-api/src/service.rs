//! How modules find each other, for example BFD for BGP and OSPF.
//!
//! The interface is a trait in a small crate that both sides depend on
//! (`rib-api`, `bfd-api`). The provider registers an implementation, the user
//! watches for it. Either can start first, and either can restart.

use std::any::{Any, TypeId};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

type Watcher = Arc<dyn Fn(Option<&(dyn Any + Send + Sync)>) + Send + Sync>;

#[derive(Default)]
struct Slot {
    /// An `Arc<T>`, boxed because `T` can be a trait object.
    value: Option<Arc<dyn Any + Send + Sync>>,
    generation: u64,
    watchers: Vec<(u64, Watcher)>,
}

#[derive(Default)]
struct Inner {
    slots: Mutex<HashMap<TypeId, Slot>>,
    /// Held while watchers run, so that they see changes in order.
    order: Mutex<()>,
    next: std::sync::atomic::AtomicU64,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

#[derive(Clone, Default)]
pub struct Services(Arc<Inner>);

/// Ends the registration or the watch when dropped.
#[must_use]
pub struct Subscription {
    inner: Weak<Inner>,
    key: TypeId,
    id: u64,
    provider: bool,
}

impl Services {
    fn id(&self) -> u64 {
        self.0.next.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1
    }

    /// Offer a service: `services.provide::<dyn BfdService>(Arc::new(..))`.
    /// Replaces an earlier one. Keep the result for as long as the service works.
    pub fn provide<T: ?Sized + Send + Sync + 'static>(&self, s: Arc<T>) -> Subscription {
        let id = self.id();
        self.set(TypeId::of::<T>(), id, Some(Arc::new(s)), None);
        Subscription { inner: Arc::downgrade(&self.0), key: TypeId::of::<T>(), id, provider: true }
    }

    pub fn get<T: ?Sized + Send + Sync + 'static>(&self) -> Option<Arc<T>> {
        let v = lock(&self.0.slots).get(&TypeId::of::<T>())?.value.clone()?;
        v.downcast_ref::<Arc<T>>().cloned()
    }

    /// Calls `f` now and whenever the service appears, restarts (called with the
    /// new one) or goes away (`None`). `f` should only pass the news on; it must
    /// not call `provide` or `watch`, or drop a [`Subscription`].
    pub fn watch<T: ?Sized + Send + Sync + 'static>(&self, f: impl Fn(Option<Arc<T>>) + Send + Sync + 'static) -> Subscription {
        let id = self.id();
        let w: Watcher = Arc::new(move |v| f(v.and_then(|v| v.downcast_ref::<Arc<T>>()).cloned()));
        let _o = lock(&self.0.order);
        let now = {
            let mut m = lock(&self.0.slots);
            let s = m.entry(TypeId::of::<T>()).or_default();
            s.watchers.push((id, w.clone()));
            s.value.clone()
        };
        w(now.as_deref());
        Subscription { inner: Arc::downgrade(&self.0), key: TypeId::of::<T>(), id, provider: false }
    }

    fn set(&self, key: TypeId, id: u64, value: Option<Arc<dyn Any + Send + Sync>>, only_if: Option<u64>) {
        let _o = lock(&self.0.order);
        let (old, watchers) = {
            let mut m = lock(&self.0.slots);
            let s = m.entry(key).or_default();
            if only_if.is_some_and(|g| g != s.generation) {
                return;
            }
            s.generation = id;
            (std::mem::replace(&mut s.value, value.clone()), s.watchers.clone())
        };
        for (_, w) in watchers {
            w(value.as_deref());
        }
        drop(old);
    }
}

impl Drop for Subscription {
    fn drop(&mut self) {
        let Some(inner) = self.inner.upgrade() else { return };
        if self.provider {
            Services(inner).set(self.key, 0, None, Some(self.id));
        } else if let Some(s) = lock(&inner.slots).get_mut(&self.key) {
            s.watchers.retain(|w| w.0 != self.id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    trait Num: Send + Sync {
        fn n(&self) -> u32;
    }
    impl Num for u32 {
        fn n(&self) -> u32 {
            *self
        }
    }

    #[test]
    fn provider_restarts() {
        let s = Services::default();
        let seen = Arc::new(Mutex::new(vec![]));
        let v = seen.clone();
        let w = s.watch::<dyn Num>(move |x| v.lock().unwrap().push(x.map(|x| x.n())));
        let a = s.provide::<dyn Num>(Arc::new(1u32));
        let b = s.provide::<dyn Num>(Arc::new(2u32));
        // The late end of the old provider does not remove the new one.
        drop(a);
        assert_eq!(s.get::<dyn Num>().unwrap().n(), 2);
        drop(b);
        assert!(s.get::<dyn Num>().is_none());
        drop(w);
        let _c = s.provide::<dyn Num>(Arc::new(3u32));
        assert_eq!(*seen.lock().unwrap(), [None, Some(1), Some(2), None]);
    }
}
