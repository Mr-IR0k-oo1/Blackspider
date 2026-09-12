import os
import time
import json
from datetime import datetime

from mitre_loader import MitreLoader
from intent_service import IntentService
from config import MITRE_PATH

INPUT_FILE = "/agent/output/clean_commands.log"
SUMMARY_LOG_FILE = "/agent/output/intent_output_log.jsonl"
FULL_LOG_FILE = "/agent/output/intent_full_output.jsonl"

POLL_INTERVAL = 1

print("Loading MITRE dataset...")
loader = MitreLoader(MITRE_PATH)
mitre_data = loader.load()

print("Total Tactics:", len(mitre_data["tactics"]))
print("Total Linux Techniques:", len(mitre_data["techniques"]))

intent_service = IntentService(mitre_data)

print("\nIntent AI File Listener Started")
print("Watching:", INPUT_FILE)
print("-" * 50)


def main():

    if not os.path.exists(INPUT_FILE):
        open(INPUT_FILE, "w").close()

    last_position = 0
    session_id = "live_session"

    while True:

        with open(INPUT_FILE, "r") as f:
            f.seek(last_position)
            new_lines = f.readlines()
            last_position = f.tell()

        for line in new_lines:

            command = line.strip()

            if not command:
                continue

            timestamp = datetime.utcnow().isoformat()

            result = intent_service.analyze_command(session_id, command)

            embedding = intent_service.embedding_model.encode(command)
            full_probs = intent_service.classifier.predict_full_distribution(
                embedding
            )

            print(
                f"[{timestamp}] {command} → "
                f"{result['predicted_tactic_id']} "
                f"(conf={result['confidence']})"
            )

            summary_entry = {
                "timestamp": timestamp,
                **result
            }

            with open(SUMMARY_LOG_FILE, "a") as log_file:
                log_file.write(json.dumps(summary_entry) + "\n")

            full_entry = {
                "timestamp": timestamp,
                "session_id": session_id,
                "input_command": command,
                "predicted_tactic_id": result["predicted_tactic_id"],
                "confidence": result["confidence"],
                "all_tactic_probabilities": full_probs
            }

            with open(FULL_LOG_FILE, "a") as full_log:
                full_log.write(json.dumps(full_entry) + "\n")

        time.sleep(POLL_INTERVAL)


if __name__ == "__main__":
    main()
