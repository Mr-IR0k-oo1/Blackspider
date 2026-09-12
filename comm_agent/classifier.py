import os
import pickle
import numpy as np


class IntentClassifier:
    """
    Loads trained classifier and performs prediction.
    """

    def __init__(self):
        classifier_path = os.path.join("trained_models", "classifier.pkl")
        encoder_path = os.path.join("trained_models", "label_encoder.pkl")

        with open(classifier_path, "rb") as f:
            self.classifier = pickle.load(f)

        with open(encoder_path, "rb") as f:
            self.label_encoder = pickle.load(f)

    # --------------------------------------------------

    def predict(self, embedding):
        predicted_index = self.classifier.predict(embedding)[0]
        predicted_tactic = self.label_encoder.inverse_transform(
            [predicted_index]
        )[0]

        probabilities = self.classifier.predict_proba(embedding)[0]
        confidence = float(np.max(probabilities))

        return predicted_tactic, confidence

    # --------------------------------------------------

    def predict_full_distribution(self, embedding):
        probabilities = self.classifier.predict_proba(embedding)[0]

        prob_dict = {}

        for idx, prob in enumerate(probabilities):
            tactic = self.label_encoder.inverse_transform([idx])[0]
            prob_dict[tactic] = float(prob)

        return prob_dict