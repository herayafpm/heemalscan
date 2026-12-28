# Linux Agent Enrollment

> [Bahasa Indonesia](../AGENT-ENROLLMENT.md) | **English**

The agent listener handles enrollment, heartbeats, target reads for targets owned by the agent, and certificate rotation. The dashboard continues to use the localhost listener. The agent runs as a Linux process and opens a connection to the central server.

For Ubuntu 26.04 `.deb` packages, follow the [native installation guide](INSTALLATION.md#install-the-agent). The guide below uses binaries directly.

## Prepare the central server

Apply all migrations with `npm run db:migrate`, including `0014_license_activation.sql`. Use PostgreSQL, the authentication key, and an admin account according to the [account guide](AUTHENTICATION.md).

Create the installation PKI once in a new directory, then keep that directory together with the installation backup.

```sh
heemalscan-server --init-agent-pki /etc/heemalscan/agent-pki
```

The PKI bundle contains the agent CA certificate, the CA signing key, and a separate installation identity key. Make the directory readable only by the central server service account. The database binds both public identities when the listener is first enabled. Reuse the same PKI on restart or recovery.

Use a trusted central HTTPS certificate that matches the name or IP used by clients. The central HTTPS certificate must also match the address used to open the dashboard. Example of running the central server on a private network:

```sh
heemalscan-server --listen 127.0.0.1:8080 \
  --tls-cert /etc/heemalscan/tls/server.crt --tls-key /etc/heemalscan/tls/server.key \
  --agent-listen 10.0.0.5:8443 --agent-pki-dir /etc/heemalscan/agent-pki \
  --license-trust seller-1=/etc/heemalscan/seller.pub.pem
```

The agent address above is an example private IP of the central server. Enable the listener on an IP and port reachable by the VPSs being managed. The admin dashboard still uses localhost. For a central server used only locally, the agent listener can also use a loopback IP.

## Enroll an agent

1. Sign in to the HTTPS dashboard as admin and enable the license under **License**. [Activation and quota](DATABASE-API.md#license-activation-and-agent-quota)
2. Open **Server & agent** and create an enrollment token. The token is stored as a hash in PostgreSQL, is single-use, and expires after 15 minutes by default.
3. On the Linux VPS, enter the token via stdin and install the issuer license public key from a trusted channel. If the central HTTPS certificate uses a private CA, add `--server-ca /path/ke/ca-https-pusat.pem`.

```bash
read -rsp 'Token enrollment: ' enrollment_token
printf '\n'
printf '%s\n' "$enrollment_token" | heemalscan-agent enroll \
  --server https://pusat.example.internal:8443 \
  --license-trust seller-1=/etc/heemalscan/seller.pub.pem \
  --name vps-produksi-01 --state-dir /var/lib/heemalscan/agent
unset enrollment_token
```

The agent verifies HTTPS before sending the token and signed CSR. The Ed25519 private key is generated and stored locally in the private identity directory. Use the same service account for enrollment and operation. The state directory uses mode 0700 and identity files 0600. If the enrollment response is lost after the token is used, an admin can revoke the leftover entry and create a new token for a new identity.

The agent verifies the license envelope and proof of assignment that binds the agent identity to the installation. During issuer rotation, run `heartbeat` or `run` with `--license-trust ID=FILE` for each key that remains trusted. That list is saved in the agent state. An already-enrolled agent can run authorized scans and restore when the license expires or is revoked.

Use `--update-trust ID=FILE` on `enroll`, `sync`, or `run` to install trust in rule packages. Run the central server, agent, and worker from the same build. The agent stores verified packages in the local SQLite queue and fetches updates during synchronization. [Update packages](DATABASE-API.md#signed-update-packages)

## Operate and revoke access

```sh
heemalscan-agent heartbeat --state-dir /var/lib/heemalscan/agent
heemalscan-agent run --state-dir /var/lib/heemalscan/agent
```

`heartbeat` tests the connection once. `run` sends a heartbeat every minute and checks for rotation. The central server displays the last heartbeat time. Certificates are valid for up to 30 days, with rotation starting 10 days before expiration. The agent saves the candidate key before the rotation request. If the response is lost, a retry with the same key can retrieve the replacement certificate during the overlap period of up to 24 hours or until the old certificate expires, whichever comes first. Rotation preserves the agent ID and heartbeat order.

On the `/server` page, select an agent then revoke its access. The central server checks the revocation status in PostgreSQL on every mTLS request. A revoked certificate fails to access the central server on the next request. After revocation or expiration, re-enrollment uses a token and a new identity directory. Back up the old state if needed.

Isolated Linux and PostgreSQL tests can be run with `bash scripts/test-auth.sh '^TestAgentIdentityOverHTTPSWithPostgres$'`. [OpenAPI](../../api/openapi.json) distinguishes dashboard operations from agent listener operations. See also [agent queue and schedule](JOB-QUEUE.md).
