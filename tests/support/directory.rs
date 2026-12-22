//! Temporary data directories.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use astrawl::store::Store;
use serde_json::Value;

/// A data directory removed when dropped.
pub struct Directory(pub PathBuf);

impl Directory {
    pub fn new() -> Self {
        static COUNT: AtomicUsize = AtomicUsize::new(0);
        let number = COUNT.fetch_add(1, Ordering::Relaxed);
        let name = format!("astrawl-store-{}-{number}", std::process::id());
        let path = std::env::temp_dir().join(name);
        let _ = fs::remove_dir_all(&path);
        Self(path)
    }

    pub fn open(&self) -> Store {
        Store::open(&self.0, None).expect("open the store")
    }

    pub fn saved(&self) -> String {
        fs::read_to_string(self.0.join("config.json")).expect("saved configuration")
    }

    pub fn object(&self, kind: &str, name: &str) -> Value {
        let saved: Value = serde_json::from_str(&self.saved()).expect("JSON");
        saved[kind][name].clone()
    }
}

impl Drop for Directory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
