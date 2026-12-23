"""Unit tests for SSH signing: python -m unittest tests.test_ssh"""

from __future__ import annotations

from datetime import timedelta
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
    load_ssh_public_identity,
)
from tiny_ca.managers.async_lifecycle_manager import AsyncCertLifecycleManager

from tiny_ca_gateway.core.base_manager import BaseCAManager
from tiny_ca_gateway.core.ssh import SSHError, SSHGrant
from tiny_ca_gateway.models import API_SETTINGS
from tiny_ca_gateway.utils.singleton import SingletonMeta

USER_KEY = (
    ed25519.Ed25519PrivateKey.generate()
    .public_key()
    .public_bytes(Encoding.OpenSSH, PublicFormat.OpenSSH)
    .decode()
)


def allow(request):
    return SSHGrant(principals=["alice"], key_id="alice@corp")


class SSHTest(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.ca = ed25519.Ed25519PrivateKey.generate()
        for name, value in {
            "db_url": f"sqlite+aiosqlite:///{self.dir}/ca.db",
            "path_to_ca_cer": str(self.dir / "ca.pem"),
            "path_to_ca_key": str(self.dir / "ca.key"),
            "audit_log_path": None,
            "ssh_ca_key": self.write_key(self.ca),
        }.items():
            patcher = mock.patch.object(API_SETTINGS, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.addCleanup(SingletonMeta._instances.clear)

    def write_key(self, key, fmt=PrivateFormat.PKCS8) -> str:
        path = self.dir / "ssh_ca.key"
        path.write_bytes(key.private_bytes(Encoding.PEM, fmt, NoEncryption()))
        return str(path)

    async def manager(self, authorizer=allow) -> BaseCAManager:
        SingletonMeta._instances.clear()
        manager = BaseCAManager(ssh_authorizer=authorizer)
        await manager._db_handler._db.init_db()
        manager._manager = AsyncCertLifecycleManager(db_handler=manager._db_handler)
        self.addAsyncCleanup(manager._db_handler._db.engine.dispose)
        return manager

    async def assert_status(self, status, manager, key=USER_KEY):
        with self.assertRaises(SSHError) as caught:
            await manager.sign_ssh_key(object(), key)
        self.assertEqual(caught.exception.status, status)

    async def test_grant_decides_what_the_certificate_allows(self):
        async def authorizer(request):
            self.assertEqual(request, "the request")
            return SSHGrant(["alice", "deploy"], "alice@corp", timedelta(minutes=5))

        response = await (await self.manager(authorizer)).sign_ssh_key(
            "the request", USER_KEY
        )
        cert = load_ssh_public_identity(response.certificate.encode())
        cert.verify_cert_signature()
        self.assertEqual(cert.valid_principals, [b"alice", b"deploy"])
        self.assertEqual(cert.key_id, b"alice@corp")
        self.assertEqual(response.serial_number, str(cert.serial))
        self.assertEqual(response.principals, ["alice", "deploy"])
        self.assertEqual(int(response.not_valid_after.timestamp()), cert.valid_before)
        self.assertLessEqual(cert.valid_before - cert.valid_after, 5 * 60 + 61)

    async def test_synchronous_authorizer(self):
        response = await (await self.manager()).sign_ssh_key(None, USER_KEY)
        self.assertEqual(response.key_id, "alice@corp")

    async def test_no_grant_is_forbidden(self):
        await self.assert_status(403, await self.manager(lambda request: None))

    async def test_without_authorizer_nothing_is_signed(self):
        await self.assert_status(503, await self.manager(None))

    async def test_without_key_nothing_is_signed(self):
        API_SETTINGS.ssh_ca_key = None
        manager = await self.manager()
        await self.assert_status(503, manager)
        with self.assertRaises(SSHError) as caught:
            manager.ssh_ca_public_key()
        self.assertEqual(caught.exception.status, 503)

    async def test_bad_public_key(self):
        await self.assert_status(422, await self.manager(), "not a key")

    async def test_authorizer_errors_are_not_swallowed(self):
        def broken(request):
            raise PermissionError("framework's own exception")

        with self.assertRaises(PermissionError):
            await (await self.manager(broken)).sign_ssh_key(None, USER_KEY)

    async def test_invalid_grant_is_a_server_error(self):
        manager = await self.manager(lambda request: SSHGrant([], "alice"))
        with self.assertRaisesRegex(ValueError, "principals"):
            await manager.sign_ssh_key(None, USER_KEY)

    async def test_ca_key_in_openssh_format(self):
        self.write_key(self.ca, PrivateFormat.OpenSSH)
        public = self.ca.public_key().public_bytes(
            Encoding.OpenSSH, PublicFormat.OpenSSH
        )
        manager = await self.manager()
        self.assertEqual(manager.ssh_ca_public_key(), public.decode() + "\n")

    async def test_unsupported_ca_key_type_fails_at_start(self):
        self.write_key(x25519.X25519PrivateKey.generate())
        with self.assertRaises(TypeError):
            BaseCAManager()


if __name__ == "__main__":
    unittest.main()
