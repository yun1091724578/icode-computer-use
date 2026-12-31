# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""Interactive-desktop session abstractions for single-desktop and parallel isolated execution."""

from ..lease import (
    DEFAULT_LOCAL_LEASE_NAME,
    DEFAULT_LOCAL_RESOURCE_ID,
    lease_filename_for_resource,
    normalize_resource_id,
)
from .backend import BackendKind, DesktopIdentity, LocalSessionBackend, ResourceResolver, SessionBackend
from .domain import UNSET, DesktopDomain, DomainPool, UnsetType

__all__ = [
    "DEFAULT_LOCAL_LEASE_NAME",
    "DEFAULT_LOCAL_RESOURCE_ID",
    "UNSET",
    "BackendKind",
    "DesktopDomain",
    "DesktopIdentity",
    "DomainPool",
    "LocalSessionBackend",
    "ResourceResolver",
    "SessionBackend",
    "UnsetType",
    "lease_filename_for_resource",
    "normalize_resource_id",
]
