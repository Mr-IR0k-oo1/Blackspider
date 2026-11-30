//! Per-session tactic history.

use std::collections::HashMap;

#[derive(Default)]
pub struct SessionManager {
    sessions: HashMap<String, Vec<String>>,
}

impl SessionManager {
    pub fn update_session(&mut self, session_id: &str, tactic_id: &str) {
        self.sessions
            .entry(session_id.to_owned())
            .or_default()
            .push(tactic_id.to_owned());
    }

    pub fn last_tactic(&self, session_id: &str) -> Option<&str> {
        self.sessions.get(session_id)?.last().map(String::as_str)
    }

    pub fn full_session(&self, session_id: &str) -> &[String] {
        self.sessions.get(session_id).map_or(&[], Vec::as_slice)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tracks_progression_per_session() {
        let mut sm = SessionManager::default();
        assert_eq!(sm.last_tactic("s1"), None);
        assert!(sm.full_session("s1").is_empty());

        sm.update_session("s1", "TA0007");
        sm.update_session("s1", "TA0004");
        sm.update_session("s2", "TA0001");

        assert_eq!(sm.last_tactic("s1"), Some("TA0004"));
        assert_eq!(sm.full_session("s1"), ["TA0007", "TA0004"]);
        assert_eq!(sm.full_session("s2"), ["TA0001"]);
    }
}
