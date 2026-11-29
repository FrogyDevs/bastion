"""Process-wide access to the master-key SecretBox."""

from __future__ import annotations

from functools import lru_cache
from typing import Annotated

from fastapi import Depends

from app.core.config import Settings, get_settings
from app.core.secretbox import SecretBox, load_secretbox


@lru_cache(maxsize=4)
def _box_for(path: str) -> SecretBox:
    return load_secretbox(path)


def get_secretbox(settings: Annotated[Settings, Depends(get_settings)]) -> SecretBox:
    return _box_for(settings.master_key_file)
