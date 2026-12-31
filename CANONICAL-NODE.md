# Cohosted canonical AI enrollment v2

The Node verifies the committed OneSoul Genesis before each exchange.
SoulAuth authenticates that Node's statement and compares its provenance
with the durable binding. SoulAuth does not independently fetch Genesis.
The configured Node is trusted for births in its own scope. This changes
the earlier single-Soul allowlist to a Node-level enrollment authority.
Only provision that scope for a Node authorized to deliver those births.

## Deployment

Set `SOULAUTH_CANONICAL_NODE_CONFIG` on SoulAuth and
`SOULSEED_SOULAUTH_CANONICAL_NODE_V2_CONFIG` on the Node. Each selects a
protected local JSON file with the same four fields. The OS deployment
script `scripts/wake-deployment/prepare-canonical-config.py` writes this format.

| Field | Meaning |
|---|---|
| contract | `soulauth.canonical-node-registration.v2` |
| node_ref | Exact Node reference ID |
| endpoint | Absolute Unix socket path or a local Windows pipe beginning with `\\.\pipe\soulauth-canonical-` |
| credential_file | Absolute path to a dedicated shared binary key of 32–4096 bytes |

Unconfigured servers do not start enrollment. Migrate both ends together.
Old registration-only frames and legacy configuration fail closed.
Apply the existing canonical_source field and unique provider/subject
index from schema.sql before enabling the listener. No runtime DDL is used.

### Unix

Set `SOULAUTH_CANONICAL_PEER_UID` to the non-root Node UID. The server
checks peer credentials before reading a request. Use absolute paths for
the configuration and key. All parent directories and both files must be
root-owned, without group or world write access. Symlinks are refused.
The server verifies and reads each opened file using one descriptor.

For a shared key, set `SOULAUTH_CANONICAL_KEY_GID` to a dedicated nonzero
group containing only the services. Install the key with that group,
owner root and mode 0440 or 0640. For private root access use 0400 or
0600 with group root or the explicitly configured group. Protect the socket
directory and allow the Node to access the group-readable socket.

### Windows

Set `SOULAUTH_CANONICAL_NODE_SID` to the full numeric SID of the Node user
or individual service. Run each service under a dedicated identity.
Sharing accounts means all processes with that identity have the same
pipe rights. Restrict the key and configuration files to the service
identities and trusted administrators.

The first and subsequent pipe instances use a protected DACL. The
SoulAuth process account has full access. A distinct Node SID has file
read/write access for the existing Tokio duplex client. Windows file write
rights for named pipes also include instance creation, so the Node account
must be trusted. No blanket administrators or local-users ACE is added.
After each creation SoulAuth reads back the access list and checks the
exact principals and rights. Remote clients are rejected.

Protect both endpoints against substitution. The v2 response is unsigned.

## Wire contract

Send one newline-delimited JSON request per connection, up to 16384 bytes.
The request carries contract, operation, soul_id, source, verified_at_ms
and proof. The source contains node_ref, ai_actor_ref and the lowercase
SHA-256 hex digest genesis_body_sha256. The proof is HMAC-SHA256 in hex
over the compact serde_json encoding of the ordered array
`[contract, operation, node_ref, soul_id, ai_actor_ref, genesis_body_sha256, verified_at_ms]`.
Both clocks must be within 30 seconds. Keep keys outside source control.

- `read` only performs lookups. A missing binding yields `absent` with the
  same soul_id. A conflicting or revoked binding fails closed.
- `register` uses the existing atomic ActorIdentity and IdentityBinding
  transaction. Exact repeats preserve the subject. Both operations require
  a single active matching binding and active Soulseed AI actor for
  `verified`, which includes soul_id, actor_identity_id and subject_key.
- After a missing acknowledgement verify the same Genesis again and read
  before retrying. Errors do not constitute absence or completion.
  No user permission, human identity, session or P4 grant is issued here.

## Verification

Run `cargo test --locked --bin soulauth canonical_node` for contract checks.
On Unix run `python3 scripts/test-canonical-v2.py /path/to/surreal-3.3.0`
for a disposable loopback in-memory database with the repository schema.
It exercises read-only absence, a lost registration reply, reconnect,
repeat registration, conflicting provenance and revocation.
