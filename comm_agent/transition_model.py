import json
from typing import List, Dict


class TransitionModel:
    """
    Loads and serves tactic transition probabilities.
    """

    def __init__(self, transition_matrix_path: str):
        self.transition_matrix = self._load_matrix(transition_matrix_path)

    # --------------------------------------------------

    def _load_matrix(self, path: str) -> Dict:
        with open(path, "r") as f:
            return json.load(f)

    # --------------------------------------------------

    def get_next_tactics(self, current_tactic: str, top_k: int = 3) -> List[Dict]:

        if current_tactic not in self.transition_matrix:
            return []

        next_tactics = self.transition_matrix[current_tactic]

        sorted_tactics = sorted(
            next_tactics.items(),
            key=lambda x: x[1],
            reverse=True
        )

        results = []

        for tactic_id, probability in sorted_tactics[:top_k]:
            results.append({
                "tactic_id": tactic_id,
                "probability": probability
            })

        return results