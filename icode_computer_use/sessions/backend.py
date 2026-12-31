# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""Minimal interactive-desktop identity and session backend protocol."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Literal, Protocol

from ..lease import DEFAULT_LOCAL_RESOURCE_ID
from ..policy import ComputerConfig, Owner

BackendKind = Literal["local", "child", "vm", "remote"]
ResourceResolver = Callable[[Owner, ComputerConfig], str]


@dataclass(frozen=True, slots=True)
class DesktopIdentity:
    """Stable identity of one interactive desktop resource."""

    resource_id: str = DEFAULT_LOCAL_RESOURCE_ID
    backend: BackendKind = "local"
    worker_id: str = "local"


class SessionBackend(Protocol):
    """Contract resolving which isolated interactive desktop resource an owner targets."""

    @property
    def kind(self) -> BackendKind: ...

    def resolve_identity(self, owner: Owner, config: ComputerConfig) -> DesktopIdentity:
        """Synchronously resolve the canonical desktop resource identity for *owner*."""
        ...


class LocalSessionBackend:
    """Default backend strictly bound to the host's single local interactive desktop."""

    @property
    def kind(self) -> BackendKind:
        return "local"

    def resolve_identity(self, owner: Owner, config: ComputerConfig) -> DesktopIdentity:
        del owner, config
        return DesktopIdentity(resource_id=DEFAULT_LOCAL_RESOURCE_ID, backend="local", worker_id="local")


_PROTOCOL_CHECK: type[SessionBackend] = LocalSessionBackend

__all__ = [
    "BackendKind",
    "DesktopIdentity",
    "LocalSessionBackend",
    "ResourceResolver",
    "SessionBackend",
]
