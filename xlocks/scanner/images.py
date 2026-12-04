"""Local image classifier (optional packages). Scores how likely each image is NSFW."""

from __future__ import annotations

import importlib.util
import io
import logging
import threading
from typing import Protocol

from xlocks.core.config import Config

log = logging.getLogger("xlocks.scanner.images")
MAX_PIXELS = 40_000_000


class ImageClassifier(Protocol):
    name: str

    def warm(self) -> None: ...

    def score(self, blobs: list[bytes]) -> list[float | None]:
        """P(NSFW) for each image, or None for one that cannot be decoded."""


class TimmImageClassifier:
    """Marqo/nsfw-image-detection-384 (Apache-2.0, 5.6M parameters), run with timm + torch."""

    name = "timm"

    def __init__(self, model_id: str, label: str = "NSFW") -> None:
        self.model_id, self.label = model_id, label
        self._lock = threading.Lock()
        self._loaded: tuple | None = None

    def warm(self) -> None:
        with self._lock:
            if self._loaded:
                return
            import timm
            import torch

            torch.set_num_threads(max(1, min(4, torch.get_num_threads())))
            model = timm.create_model(f"hf-hub:{self.model_id}", pretrained=True).eval()
            transform = timm.data.create_transform(
                **timm.data.resolve_model_data_config(model), is_training=False)
            names = list(model.pretrained_cfg["label_names"])
            if self.label not in names:
                raise RuntimeError(f"model has no '{self.label}' class (has {names})")
            self._loaded = (model, transform, names.index(self.label), torch)

    def score(self, blobs: list[bytes]) -> list[float | None]:
        from PIL import Image

        Image.MAX_IMAGE_PIXELS = MAX_PIXELS
        self.warm()
        model, transform, index, torch = self._loaded
        tensors, positions = [], []
        results: list[float | None] = [None] * len(blobs)
        for position, blob in enumerate(blobs):
            try:
                with Image.open(io.BytesIO(blob)) as image:
                    tensors.append(transform(image.convert("RGB")))
                positions.append(position)
            except Exception:  # corrupt, bomb, unsupported: simply not scored
                continue
        if tensors:
            with torch.no_grad():
                probabilities = model(torch.stack(tensors)).softmax(dim=-1)[:, index].tolist()
            for position, value in zip(positions, probabilities):
                results[position] = float(value)
        return results


def load_image_classifier(config: Config) -> ImageClassifier | None:
    if config.image_backend == "none":
        return None
    missing = [m for m in ("torch", "timm", "PIL") if importlib.util.find_spec(m) is None]
    if missing:
        level = log.warning if config.image_backend == "timm" else log.info
        level("image scanning is off: missing %s (see README, 'Image scanning')", missing)
        return None
    return TimmImageClassifier(config.image_model)
