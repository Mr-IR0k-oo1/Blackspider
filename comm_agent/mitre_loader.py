import json
import os
from typing import Dict, List


class MitreLoader:
    """
    Loads MITRE enterprise-attack STIX bundle and extracts:

    - Tactics (TAxxxx)
    - Linux-supported Techniques (Txxxx)
    - Technique -> Tactic mapping
    """

    def __init__(self, mitre_file_path: str):
        self.mitre_file_path = mitre_file_path
        self.bundle = None

        # Output structures
        self.tactics: Dict[str, Dict] = {}
        self.techniques: Dict[str, Dict] = {}
        self.technique_to_tactic: Dict[str, List[str]] = {}

        # Internal lookup
        self.object_lookup = {}

    # ==========================================================
    # PUBLIC METHOD
    # ==========================================================

    def load(self) -> Dict:
        """
        Main entry point.
        """
        self._load_bundle()
        self._build_object_lookup()
        self._extract_tactics()
        self._extract_techniques()
        self._map_techniques_to_tactics()

        return {
            "tactics": self.tactics,
            "techniques": self.techniques,
            "technique_to_tactic": self.technique_to_tactic
        }

    # ==========================================================
    # INTERNAL METHODS
    # ==========================================================

    def _load_bundle(self):
        if not os.path.exists(self.mitre_file_path):
            raise FileNotFoundError(
                f"MITRE file not found at {self.mitre_file_path}"
            )

        with open(self.mitre_file_path, "r", encoding="utf-8") as f:
            self.bundle = json.load(f)

        if self.bundle.get("type") != "bundle":
            raise ValueError("Invalid MITRE STIX bundle format")

    def _build_object_lookup(self):
        """
        Build ID → object mapping for fast access.
        """
        self.object_lookup = {
            obj["id"]: obj
            for obj in self.bundle.get("objects", [])
            if "id" in obj
        }

    # ----------------------------------------------------------

    def _extract_tactics(self):
        """
        Extract all x-mitre-tactic objects.
        """
        for obj in self.bundle.get("objects", []):
            if obj.get("type") == "x-mitre-tactic":

                tactic_id = self._extract_external_id(obj, prefix="TA")
                if not tactic_id:
                    continue

                self.tactics[tactic_id] = {
                    "name": obj.get("name"),
                    "description": obj.get("description", "")
                }

    # ----------------------------------------------------------

    def _extract_techniques(self):
        """
        Extract all Linux-supported attack-pattern objects.
        Includes sub-techniques.
        """
        for obj in self.bundle.get("objects", []):

            if obj.get("type") != "attack-pattern":
                continue

            if obj.get("x_mitre_deprecated", False):
                continue

            platforms = obj.get("x_mitre_platforms", [])

            if "Linux" not in platforms:
                continue

            technique_id = self._extract_external_id(obj, prefix="T")
            if not technique_id:
                continue

            self.techniques[technique_id] = {
                "name": obj.get("name"),
                "description": obj.get("description", ""),
                "platforms": platforms,
                "is_subtechnique": obj.get("x_mitre_is_subtechnique", False),
                "tactic_ids": []
            }

    # ----------------------------------------------------------

    def _map_techniques_to_tactics(self):
        """
        Map technique -> tactic using kill_chain_phases.
        This is the correct STIX-based mapping.
        """

        for obj in self.bundle.get("objects", []):

            if obj.get("type") != "attack-pattern":
                continue

            technique_id = self._extract_external_id(obj, prefix="T")
            if technique_id not in self.techniques:
                continue

            kill_chain_phases = obj.get("kill_chain_phases", [])

            for phase in kill_chain_phases:
                if phase.get("kill_chain_name") != "mitre-attack":
                    continue

                phase_name = phase.get("phase_name")

                tactic_id = self._get_tactic_id_from_phase_name(phase_name)

                if tactic_id and tactic_id in self.tactics:

                    if tactic_id not in self.techniques[technique_id]["tactic_ids"]:
                        self.techniques[technique_id]["tactic_ids"].append(tactic_id)

                    if technique_id not in self.technique_to_tactic:
                        self.technique_to_tactic[technique_id] = []

                    if tactic_id not in self.technique_to_tactic[technique_id]:
                        self.technique_to_tactic[technique_id].append(tactic_id)

    # ==========================================================
    # HELPER METHODS
    # ==========================================================

    def _extract_external_id(self, obj: Dict, prefix: str):
        """
        Extract external_id starting with prefix (T or TA).
        """
        for ref in obj.get("external_references", []):
            external_id = ref.get("external_id")
            if external_id and external_id.startswith(prefix):
                return external_id
        return None

    def _get_tactic_id_from_phase_name(self, phase_name: str):
        """
        Convert phase_name to TAxxxx by matching tactic name.
        """
        for tactic_id, tactic_data in self.tactics.items():
            if tactic_data["name"].lower().replace(" ", "-") == phase_name:
                return tactic_id
        return None

# from app.mitre.mitre_loader import MitreLoader
# import os

# mitre_path = os.path.join(
#     "app",
#     "mitre",
#     "enterprise-attack.json"
# )

# loader = MitreLoader(mitre_path)
# data = loader.load()

# print("Total Tactics:", len(data["tactics"]))
# print("Total Linux Techniques:", len(data["techniques"]))

# # Print sample
# sample_key = list(data["techniques"].keys())[0]
# print("\nSample Technique:")
# print(sample_key)
# print(data["techniques"][sample_key])