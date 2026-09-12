from typing import Dict, List

class MitreMapper:
    """
    Provides query utilities on loaded MITRE data.
    """

    def __init__(self, mitre_data: Dict):
        self.tactics = mitre_data["tactics"]
        self.techniques = mitre_data["techniques"]
        self.technique_to_tactic = mitre_data["technique_to_tactic"]

    # --------------------------------------------------

    def get_all_tactics(self) -> Dict:
        return self.tactics

    # --------------------------------------------------

    def get_all_techniques(self) -> Dict:
        return self.techniques

    # --------------------------------------------------

    def get_techniques_by_tactic(self, tactic_id: str) -> List[Dict]:
        """
        Return all techniques belonging to a tactic.
        """

        results = []

        for technique_id, tactic_ids in self.technique_to_tactic.items():
            if tactic_id in tactic_ids:
                technique_data = self.techniques.get(technique_id)
                if technique_data:
                    results.append({
                        "technique_id": technique_id,
                        "name": technique_data["name"],
                        "description": technique_data["description"]
                    })

        return results

    # --------------------------------------------------

    def get_tactics_for_technique(self, technique_id: str) -> List[str]:
        return self.technique_to_tactic.get(technique_id, [])

