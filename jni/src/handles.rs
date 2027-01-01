//! Clone the entry under the table lock, then lock only that relay.
//! Keep the entry visible until shutdown finishes so concurrent stops wait.
use icebridge::embedded::Relay;
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex, MutexGuard},
};

struct Table {
    last: i64,
    running: BTreeMap<i64, Arc<Mutex<Relay>>>,
}

fn table() -> MutexGuard<'static, Table> {
    static TABLE: Mutex<Table> = Mutex::new(Table {
        last: 0,
        running: BTreeMap::new(),
    });
    TABLE.lock().unwrap_or_else(|e| e.into_inner())
}

pub(crate) fn insert(relay: Relay) -> Result<i64, &'static str> {
    let mut table = table();
    let id = table.last.checked_add(1).ok_or("relay handles exhausted")?;
    table.last = id;
    table.running.insert(id, Arc::new(Mutex::new(relay)));
    Ok(id)
}

fn lookup(id: i64) -> Option<Arc<Mutex<Relay>>> {
    table().running.get(&id).cloned()
}

/// Ask a relay, or answer with zero for an unknown handle.
pub(crate) fn ask<T: Default>(id: i64, get: fn(&Relay) -> T) -> T {
    lookup(id).map_or_else(T::default, |relay| {
        get(&relay.lock().unwrap_or_else(|e| e.into_inner()))
    })
}

pub(crate) fn stop(id: i64) -> bool {
    let Some(relay) = lookup(id) else {
        return false;
    };
    relay.lock().unwrap_or_else(|e| e.into_inner()).stop();
    table().running.remove(&id).is_some()
}
