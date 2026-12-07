//! Global registry of parsed Dex files. Only one active frame at a time.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock, RwLock};

use crate::dex::DexFile;

struct Registry {
    dfs: HashMap<PathBuf, Arc<DexFile>>,
    current: Option<PathBuf>,
}

fn registry() -> &'static RwLock<Registry> {
    static REG: OnceLock<RwLock<Registry>> = OnceLock::new();
    REG.get_or_init(|| {
        RwLock::new(Registry {
            dfs: HashMap::new(),
            current: None,
        })
    })
}

pub fn insert_current(key: PathBuf, df: Arc<DexFile>) {
    let mut reg = registry().write().unwrap();
    reg.dfs.insert(key.clone(), df);
    reg.current = Some(key);
}

pub fn current() -> Option<Arc<DexFile>> {
    let reg = registry().read().unwrap();
    reg.current.as_ref().and_then(|k| reg.dfs.get(k)).cloned()
}
