use std::collections::{HashMap, HashSet};

pub trait VerifierState {
    fn first_seen(&self, did: &str, seq: u64) -> Option<String>;
    fn remember(&mut self, did: &str, seq: u64, record_id: &str);
    fn mark_forked(&mut self, did: &str);
    fn is_forked(&self, did: &str) -> bool;
}

#[derive(Debug, Default)]
pub struct InMemoryState {
    first_seen: HashMap<(String, u64), String>,
    forked: HashSet<String>,
}

impl InMemoryState {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn iter_first_seen(&self) -> impl Iterator<Item = (&(String, u64), &String)> {
        self.first_seen.iter()
    }

    pub fn forked_identities(&self) -> impl Iterator<Item = &String> {
        self.forked.iter()
    }
}

impl VerifierState for InMemoryState {
    fn first_seen(&self, did: &str, seq: u64) -> Option<String> {
        self.first_seen.get(&(did.to_owned(), seq)).cloned()
    }

    fn remember(&mut self, did: &str, seq: u64, record_id: &str) {
        self.first_seen
            .entry((did.to_owned(), seq))
            .or_insert_with(|| record_id.to_owned());
    }

    fn mark_forked(&mut self, did: &str) {
        self.forked.insert(did.to_owned());
    }

    fn is_forked(&self, did: &str) -> bool {
        self.forked.contains(did)
    }
}
