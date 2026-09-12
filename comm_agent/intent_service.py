import numpy as np

from mitre_mapper import MitreMapper
from embedding_model import EmbeddingModel
from classifier import IntentClassifier
from transition_model import TransitionModel
from session_manager import SessionManager
from config import TRANSITION_MATRIX_PATH


class IntentService:
    """
    Full session-aware intent analysis pipeline.

    Flow:
    Command → Embedding → Classifier → Transition Prediction
    """

    def __init__(self, mitre_data):

        # -----------------------------
        # MITRE Mapping
        # -----------------------------
        self.mitre_mapper = MitreMapper(mitre_data)
        self.tactics = mitre_data["tactics"]

        # -----------------------------
        # Models
        # -----------------------------
        self.embedding_model = EmbeddingModel()
        self.classifier = IntentClassifier()
        self.transition_model = TransitionModel(TRANSITION_MATRIX_PATH)

        # -----------------------------
        # Session Tracking
        # -----------------------------
        self.session_manager = SessionManager()

    # ------------------------------------------------------
    # Main Inference Method
    # ------------------------------------------------------

    def analyze_command(self, session_id: str, command: str):
        """
        Analyze a single command within a session.
        """

        # 1️⃣ Get previous tactic (if any)
        previous_tactic = self.session_manager.get_last_tactic(session_id)

        # 2️⃣ Generate embedding
        embedding = self.embedding_model.encode(command)

        # 3️⃣ Predict tactic + confidence
        predicted_tactic_id, confidence = self.classifier.predict(embedding)

        # 4️⃣ Update session progression
        self.session_manager.update_session(session_id, predicted_tactic_id)

        # 5️⃣ Get likely next tactics
        likely_next = self.transition_model.get_next_tactics(
            predicted_tactic_id,
            top_k=3
        )

        # 6️⃣ Retrieve MITRE tactic info
        tactic_info = self.tactics.get(predicted_tactic_id, {})

        # 7️⃣ Retrieve techniques under tactic
        techniques = self.mitre_mapper.get_techniques_by_tactic(
            predicted_tactic_id
        )

        return {
            "session_id": session_id,
            "input_command": command,
            "previous_tactic": previous_tactic,
            "predicted_tactic_id": predicted_tactic_id,
            "predicted_tactic_name": tactic_info.get("name"),
            "confidence": round(confidence, 4),
            "likely_next_tactics": likely_next,
            "possible_techniques": techniques[:10],
            "session_progression": self.session_manager.get_full_session(session_id)
        }

    # ------------------------------------------------------
    # Optional: Full Probability Distribution
    # ------------------------------------------------------

    def get_full_probabilities(self, command: str):
        """
        Returns probability for all tactics.
        Useful for pie chart visualization.
        """

        embedding = self.embedding_model.encode(command)
        return self.classifier.predict_full_distribution(embedding)