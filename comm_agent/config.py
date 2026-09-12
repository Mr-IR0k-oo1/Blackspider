import os

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

MODEL_DIR = os.path.join("trained_models")
EMBEDDING_MODEL_DIR = os.path.join("models", "minilm")

CLASSIFIER_PATH = os.path.join(MODEL_DIR, "classifier.pkl")
ENCODER_PATH = os.path.join(MODEL_DIR, "label_encoder.pkl")
TRANSITION_MATRIX_PATH = os.path.join("data", "transition_matrix.json")
MITRE_PATH = os.path.join("data", "enterprise-attack.json")