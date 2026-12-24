"""
SSH certificate signing: the contract between the gateway and your app.

The gateway does not know your users.  An *authorizer* supplied by the
application identifies the user behind a request and decides which server
accounts the certificate is valid for.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.serialization import (
    load_pem_private_key,
    load_ssh_private_key,
)
from tiny_ca.ssh import DEFAULT_SSH_EXTENSIONS
from tiny_ca.utils.keys import PRIVATE_KEY_TYPES, PrivateKey


@dataclass(frozen=True)
class SSHGrant:
    """
    What the authorizer allows.

    ``principals`` are server account names; ``key_id`` identifies the user in
    the ``sshd`` log and the audit log.
    """

    principals: Sequence[str]
    key_id: str
    ttl: timedelta = timedelta(hours=8)
    extensions: Sequence[str] = DEFAULT_SSH_EXTENSIONS


#: Called with the framework's request object.  Returns ``None`` to refuse;
#: may be async and may raise the framework's own HTTP exceptions.
SSHAuthorizer = Callable[[Any], SSHGrant | None | Awaitable[SSHGrant | None]]


class SSHError(Exception):
    """An SSH request that must be answered with HTTP *status*."""

    def __init__(self, status: int, detail: str) -> None:
        super().__init__(detail)
        self.status = status


def load_ssh_ca_key(path: str) -> PrivateKey:
    """Read an unencrypted private key in PEM or OpenSSH format."""
    data = Path(path).read_bytes()
    load = (
        load_ssh_private_key
        if b"BEGIN OPENSSH PRIVATE KEY" in data
        else load_pem_private_key
    )
    key = load(data, password=None)
    if not isinstance(key, PRIVATE_KEY_TYPES):
        raise TypeError(f"Unsupported SSH CA key type: {type(key).__name__}")
    return key  # type: ignore[return-value]
