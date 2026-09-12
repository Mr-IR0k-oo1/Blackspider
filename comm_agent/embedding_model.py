import os
from sentence_transformers import SentenceTransformer


class EmbeddingModel:
    """
    Handles loading and inference of transformer embedding model.
    """

    def __init__(self):
        model_path = os.path.join("models", "minilm")
        self.model = SentenceTransformer(model_path)

    # --------------------------------------------------

    def encode(self, text: str):
        return self.model.encode(
            [text],
            convert_to_numpy=True
        )