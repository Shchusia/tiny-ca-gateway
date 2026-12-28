"""
Demo SSH authorizer shared by the example apps.

Replace it with your own login: it must identify the user behind *request*
and return only the server accounts that user may log in to.
"""

from datetime import timedelta

from tiny_ca_gateway.core.ssh import SSHGrant

# Demo only: never keep real tokens in code.
DEMO_USERS = {"Bearer demo-alice-token": "alice"}


def authorize_ssh(request) -> SSHGrant | None:
    user = DEMO_USERS.get(request.headers.get("Authorization"))
    if user is None:
        return None
    return SSHGrant(principals=[user], key_id=user, ttl=timedelta(hours=8))
