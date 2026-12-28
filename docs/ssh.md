# SSH certificates

The gateway can act as an SSH CA: a user sends a public key and receives a
certificate that your servers accept for a few hours.  No `authorized_keys`
to distribute or clean up.

```
user ── POST /ssh/sign ──► gateway ──► your ssh_authorizer ──► SSHGrant or refusal
     ◄── certificate ─────    │
                              └──► ssh_certificates table + audit log
user ── ssh alice@server ──► sshd trusts the CA key (TrustedUserCAKeys)
```

## 1. Create the SSH CA key

```bash
ssh-keygen -t ed25519 -N "" -f ssh_ca -C "ssh user CA"
export SSH_CA_KEY=/etc/my-app/ssh_ca
```

- PEM and OpenSSH formats are accepted; the key must not be encrypted, so
  restrict the file to the service account (`chmod 600`).
- Use a key that is not `CA_KEY`.
- The key is read when the CA manager is created.  A missing file or an
  unsupported key type stops the application from starting.

## 2. Write the authorizer

The gateway does not know your users.  You pass a function that receives the
framework's request object and returns an `SSHGrant`, or `None` to refuse:

```python
from datetime import timedelta
from tiny_ca_gateway.core.ssh import SSHGrant

async def authorize_ssh(request):
    user = await my_login(request)
    if user is None:
        return None
    return SSHGrant(
        principals=user.server_accounts,
        key_id=user.email,
        ttl=timedelta(hours=8),
    )
```

| `SSHGrant` field | Default | Meaning |
|---|---|---|
| `principals` | required | Server accounts the certificate is valid for; must not be empty |
| `key_id` | required | Who asked; written to the `sshd` log and the audit log |
| `ttl` | 8 hours | Certificate lifetime |
| `extensions` | `("permit-pty",)` | Add `"permit-port-forwarding"`, `"permit-agent-forwarding"`, `"permit-X11-forwarding"` or `"permit-user-rc"` when needed |

The function may be sync or async, and may raise the framework's own HTTP
exceptions (for example 401).  Framework examples:
[FastAPI](fastapi.md#ssh-certificates) · [Flask](flask.md#ssh-certificates) ·
[aiohttp](aiohttp.md#ssh-certificates) · [Django](django.md#ssh-certificates).

Security notes:

- `API_TOKEN` is **not** checked on `/ssh/sign`.  The authorizer is the only
  protection, so never return a grant for an unidentified request.
- Take `principals` from your own records, never from the request.
- If you identify users by a session cookie, do not allow foreign origins with
  credentials in your CORS settings: they could read the issued certificate.
- Pass `ssh_authorizer` when the manager is **first** created.  Managers are
  singletons, and later arguments are ignored.

## 3. Configure the servers

```bash
curl -fo /etc/ssh/user_ca.pub https://ca.example.com/api/v1/ca/ssh/ca.pub
echo "TrustedUserCAKeys /etc/ssh/user_ca.pub" >> /etc/ssh/sshd_config
sshd -t && systemctl reload sshd        # the unit is "ssh" on Debian / Ubuntu
```

Fetch the key over HTTPS: whoever can replace it can log in to the server.

## 4. Get a certificate and log in

```bash
curl -f -X POST https://ca.example.com/api/v1/ca/ssh/sign \
  -H "Authorization: Bearer $USER_TOKEN" -H "Content-Type: application/json" \
  -d "{\"public_key\": $(jq -Rs . < ~/.ssh/id_ed25519.pub)}" \
  | jq -r .certificate > ~/.ssh/id_ed25519-cert.pub

ssh-keygen -L -f ~/.ssh/id_ed25519-cert.pub
ssh alice@server
```

## API

### `GET /ssh/ca.pub`

Public.  Returns the CA public key as one `text/plain` line.

### `POST /ssh/sign`

```json
{"public_key": "ssh-ed25519 AAAA... alice@laptop"}
```

`public_key` is the only field; anything else (such as `principals`) is
answered with 422.  Accepted keys: Ed25519, ECDSA P-256/384/521 and RSA of at
least 2048 bits.  Hardware-backed `sk-*` keys are not supported.

```json
{
  "certificate": "ssh-ed25519-cert-v01@openssh.com AAAA...",
  "serial_number": "5741688499912352337",
  "key_id": "alice@example.com",
  "principals": ["alice"],
  "not_valid_after": "2026-12-24T01:34:45Z"
}
```

`serial_number` is a string because a 64-bit value does not fit a JavaScript
number.

| Status | Reason |
|---|---|
| 200 | Certificate issued |
| 403 | The authorizer returned `None` |
| 422 | Bad request body, or a malformed, weak or unsupported key |
| 500 | The authorizer failed or returned an invalid grant, or the certificate could not be stored |
| 503 | `SSH_CA_KEY` or `ssh_authorizer` is not set |

## Audit and revocation

Every certificate is stored in the `ssh_certificates` table and, when
`AUDIT_LOG_PATH` is set, logged as `ssh_certificate.issued`.

There is no revocation endpoint yet, so keep `ttl` short.  In an emergency,
look up the serial and build a revocation list with `ssh-keygen`:

```bash
sqlite3 ca.db "SELECT serial_number, key_id, not_valid_after FROM ssh_certificates"
echo "serial: 1234567890" > revoke.txt
ssh-keygen -k -f revoked.krl -s user_ca.pub revoke.txt
```

Copy `revoked.krl` to every server and set `RevokedKeys /etc/ssh/revoked.krl`.
If that file is missing or unreadable, `sshd` refuses **all** public-key logins.

## Replacing the CA key

1. Add the new public key as a second line of `user_ca.pub` on every server.
2. Point `SSH_CA_KEY` to the new key and restart the application.
3. After the longest `ttl` has passed, remove the old line.

If the old key leaked, remove its line immediately instead.

## Troubleshooting

| Symptom | Check |
|---|---|
| 503 although `SSH_CA_KEY` is set | Was the manager first created without `ssh_authorizer`? |
| `ssh` still asks for a password | Is the account in *Principals* (`ssh-keygen -L`)?  Is the certificate still valid?  Do the clocks agree? |
| Certificate is not offered | It must be next to the key and named `<key>-cert.pub` |
| Port forwarding is refused | Grant `"permit-port-forwarding"` in `extensions` |
| No reason visible | `ssh -v` on the client, the `sshd` log on the server |

## Upgrading from 1.x

The `ssh_certificates` table is created on startup.  SSH stays off until you
set `SSH_CA_KEY` and pass `ssh_authorizer`; existing endpoints are unchanged.
