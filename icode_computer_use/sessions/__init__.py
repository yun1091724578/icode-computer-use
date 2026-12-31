# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""Interactive-desktop session abstractions for single-desktop and parallel isolated execution."""

from ..lease import (
    DEFAULT_LOCAL_LEASE_NAME,
    DEFAULT_LOCAL_RESOURCE_ID,
    lease_filename_for_resource,
    normalize_resource_id,
)
from .backend import (
    AsyncSessionBackend,
    BackendKind,
    DesktopIdentity,
    LocalSessionBackend,
    PreparedTarget,
    ResourceResolver,
    SessionBackend,
)
from .domain import UNSET, DesktopDomain, DomainPool, OwnerSlot, RuntimeInstance, RuntimeState, UnsetType

__all__ = [
    "DEFAULT_LOCAL_LEASE_NAME",
    "DEFAULT_LOCAL_RESOURCE_ID",
    "UNSET",
    "AsyncSessionBackend",
    "BackendKind",
    "DesktopDomain",
    "DesktopIdentity",
    "DomainPool",
    "LocalSessionBackend",
    "OwnerSlot",
    "PreparedTarget",
    "ResourceResolver",
    "RuntimeInstance",
    "RuntimeState",
    "SessionBackend",
    "UnsetType",
    "lease_filename_for_resource",
    "normalize_resource_id",
]
