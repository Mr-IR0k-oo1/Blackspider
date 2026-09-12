class SessionManager:
    """
    Tracks attacker session progression.
    Stores predicted tactics for each session.
    """

    def __init__(self):
        self.sessions = {}

    # --------------------------------------------------

    def update_session(self, session_id: str, tactic_id: str):
        if session_id not in self.sessions:
            self.sessions[session_id] = []

        self.sessions[session_id].append(tactic_id)

    # --------------------------------------------------

    def get_last_tactic(self, session_id: str):
        if session_id not in self.sessions:
            return None

        if not self.sessions[session_id]:
            return None

        return self.sessions[session_id][-1]

    # --------------------------------------------------

    def get_full_session(self, session_id: str):
        return self.sessions.get(session_id, [])