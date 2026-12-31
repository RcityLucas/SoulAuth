//! Cohosted Node ingress. No public route, human role, or self-declared SoulId
//! can mint a canonical binding. The configured Node must verify OneSoul first.
use crate::{
    error::{AuthError, Result},
    models::{
        actor_identity::{ActorIdentity, ActorKind},
        identity_binding::{CanonicalSource, IdentityBinding},
    },
    services::database::Database,
};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
#[cfg(unix)]
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::{path::PathBuf, sync::Arc};
#[cfg(windows)]
use tokio::net::windows::named_pipe::NamedPipeServer;
#[cfg(windows)]
mod pipe;
#[cfg(unix)]
mod unix;
#[cfg(unix)]
use tokio::net::UnixListener;
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader},
    sync::watch,
    time::{timeout, Duration},
};
const CONTRACT: &str = "soulauth.canonical-node-registration.v2";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    contract: String,
    endpoint: String,
    node_ref: String,
    credential_file: PathBuf,
}

#[derive(Deserialize, Serialize, Copy, Clone, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum Operation {
    Read,
    Register,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Request {
    contract: String,
    operation: Operation,
    soul_id: String,
    source: CanonicalSource,
    verified_at_ms: i64,
    proof: String,
}
#[derive(Serialize)]
#[serde(tag = "status", rename_all = "lowercase")]
enum Reply {
    Absent {
        soul_id: String,
    },
    Verified {
        soul_id: String,
        actor_identity_id: String,
        subject_key: String,
    },
}

pub struct CanonicalNodeIngress {
    #[cfg(unix)]
    listener: UnixListener,
    #[cfg(unix)]
    peer_uid: u32,
    #[cfg(windows)]
    listener: NamedPipeServer,
    #[cfg(windows)]
    endpoint: String,
    #[cfg(windows)]
    access: pipe::Access,
    node: String,
    key: Vec<u8>,
}
impl CanonicalNodeIngress {
    pub fn configured() -> anyhow::Result<Option<Self>> {
        let Some(path) = std::env::var_os("SOULAUTH_CANONICAL_NODE_CONFIG") else {
            return Ok(None);
        };
        #[cfg(unix)]
        let bytes = unix::load(std::path::Path::new(&path), false)?;
        #[cfg(windows)]
        let bytes = {
            anyhow::ensure!(
                std::fs::symlink_metadata(&path)?.is_file(),
                "invalid canonical config"
            );
            std::fs::read(path)?
        };
        let config: Config = serde_json::from_slice(&bytes)?;
        anyhow::ensure!(
            config.contract == CONTRACT
                && !config.node_ref.trim().is_empty()
                && config.credential_file.is_absolute(),
            "invalid canonical scope"
        );
        #[cfg(unix)]
        let key = unix::load(&config.credential_file, true)?;
        #[cfg(windows)]
        let key = {
            let meta = std::fs::symlink_metadata(&config.credential_file)?;
            anyhow::ensure!(
                meta.is_file() && (32..=4096).contains(&meta.len()),
                "invalid credential file"
            );
            std::fs::read(config.credential_file)?
        };
        anyhow::ensure!(
            (32..=4096).contains(&key.len()),
            "invalid credential length"
        );
        #[cfg(unix)]
        {
            let peer_uid = std::env::var("SOULAUTH_CANONICAL_PEER_UID")?.parse::<u32>()?;
            anyhow::ensure!(peer_uid != 0, "non-root Node required");
            let path = std::path::Path::new(&config.endpoint);
            anyhow::ensure!(path.is_absolute(), "absolute canonical socket required");
            let parent = std::fs::symlink_metadata(
                path.parent()
                    .ok_or_else(|| anyhow::anyhow!("missing socket parent"))?,
            )?;
            anyhow::ensure!(
                parent.is_dir() && parent.mode() & 0o022 == 0,
                "canonical Node socket directory must not be group/world writable"
            );
            match std::fs::symlink_metadata(path) {
                Ok(meta) => {
                    anyhow::ensure!(
                        meta.file_type().is_socket() && meta.uid() == parent.uid(),
                        "refusing to replace non-owned socket"
                    );
                    // A live peer is never unlinked. A stale socket is safe in this private directory.
                    anyhow::ensure!(
                        std::os::unix::net::UnixStream::connect(path).is_err(),
                        "canonical Node socket already active"
                    );
                    std::fs::remove_file(path)?;
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
            let listener = UnixListener::bind(path)?;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))?;
            Ok(Some(Self {
                listener,
                peer_uid,
                node: config.node_ref,
                key,
            }))
        }
        #[cfg(windows)]
        {
            let suffix = config
                .endpoint
                .strip_prefix(r"\\.\pipe\soulauth-canonical-")
                .ok_or_else(|| anyhow::anyhow!("invalid local pipe"))?;
            anyhow::ensure!(
                !suffix.is_empty() && !suffix.contains(['/', '\\']),
                "invalid pipe name"
            );
            let access = pipe::Access::configured()?;
            let listener = access.create(&config.endpoint, true)?;
            Ok(Some(Self {
                listener,
                access,
                endpoint: config.endpoint,
                node: config.node_ref,
                key,
            }))
        }
    }
    pub async fn run(
        self,
        db: Arc<Database>,
        mut stop: watch::Receiver<bool>,
    ) -> anyhow::Result<()> {
        #[cfg(windows)]
        let mut listener = self.listener;
        loop {
            #[cfg(unix)]
            let stream = {
                let (stream, _) =
                    tokio::select! {_=stop.changed()=>return Ok(()),r=self.listener.accept()=>r?};
                if stream.peer_cred()?.uid() != self.peer_uid {
                    continue;
                }
                stream
            };
            #[cfg(windows)]
            let stream = {
                tokio::select! {_=stop.changed()=>return Ok(()),r=listener.connect()=>r?};
                let next = self.access.create(&self.endpoint, false)?;
                std::mem::replace(&mut listener, next)
            };
            let _ = timeout(
                Duration::from_secs(10),
                Self::handle(stream, &db, &self.node, &self.key),
            )
            .await;
        }
    }
    async fn handle(
        stream: impl AsyncRead + AsyncWrite + Unpin,
        db: &Database,
        node: &str,
        key: &[u8],
    ) -> anyhow::Result<()> {
        let mut reader = BufReader::new(stream);
        let mut frame = Vec::new();
        loop {
            let available = reader.fill_buf().await?;
            anyhow::ensure!(!available.is_empty(), "incomplete canonical request");
            let count = available
                .iter()
                .position(|b| *b == b'\n')
                .map_or(available.len(), |i| i + 1);
            anyhow::ensure!(frame.len() + count <= 16_384, "canonical request too large");
            let done = available[count - 1] == b'\n';
            frame.extend_from_slice(&available[..count]);
            reader.consume(count);
            if done {
                break;
            }
        }
        let request: Request = serde_json::from_slice(&frame)?;
        validate(node, key, &request, chrono::Utc::now().timestamp_millis())?;
        if request.operation == Operation::Register {
            register(db, &request).await?;
        }
        let reply = readback(db, &request).await?;
        let mut bytes = serde_json::to_vec(&reply)?;
        bytes.push(b'\n');
        reader.get_mut().write_all(&bytes).await?;
        reader.get_mut().shutdown().await?;
        Ok(())
    }
}

fn validate(node: &str, key: &[u8], r: &Request, now: i64) -> Result<()> {
    let source = &r.source;
    if r.contract != CONTRACT
        || source.node_ref != node
        || r.soul_id.trim().is_empty()
        || source.ai_actor_ref.trim().is_empty()
        || now.abs_diff(r.verified_at_ms) > 30_000
        || source.genesis_body_sha256.len() != 64
        || !source
            .genesis_body_sha256
            .bytes()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        || r.proof.len() != 64
        || !r.proof.is_ascii()
    {
        return Err(AuthError::PermissionDenied);
    }
    let body = serde_json::to_vec(&(
        CONTRACT,
        r.operation,
        node,
        &r.soul_id,
        &source.ai_actor_ref,
        &source.genesis_body_sha256,
        r.verified_at_ms,
    ))
    .map_err(|_| AuthError::PermissionDenied)?;
    let mut mac = Hmac::<Sha256>::new_from_slice(key).map_err(|_| AuthError::PermissionDenied)?;
    mac.update(&body);
    let mut proof = [0u8; 32];
    for (i, b) in proof.iter_mut().enumerate() {
        *b = u8::from_str_radix(&r.proof[2 * i..2 * i + 2], 16)
            .map_err(|_| AuthError::PermissionDenied)?;
    }
    mac.verify_slice(&proof)
        .map_err(|_| AuthError::PermissionDenied)
}

async fn register(db: &Database, request: &Request) -> Result<()> {
    let key = format!("canonical-{:x}", Sha256::digest(request.soul_id.as_bytes()));
    let subject = uuid::Uuid::new_v4().to_string();
    db.raw_query(
        "canonical_node_register",
        r#"
        BEGIN TRANSACTION;
        LET $existing = SELECT * FROM identity_binding
            WHERE provider = 'soulseed' AND provider_subject = $soul_id;
        IF array::len($existing) = 0 {
            CREATE type::record('actor_identity', $key) CONTENT {
                subject_key: $subject, actor_kind: 'ai_actor', identity_source: 'soulseed',
                status: 'active', created_at: $now, updated_at: $now
            };
            CREATE type::record('identity_binding', $key) CONTENT {
                actor_identity_id: type::record('actor_identity', $key),
                provider: 'soulseed', provider_subject: $soul_id, binding_type: 'canonical',
                verification_state: 'verified', bound_at: $now, canonical_source: $source
            };
        };
        COMMIT TRANSACTION;
    "#,
        serde_json::json!({"key":key,"subject":subject,"soul_id":request.soul_id,
        "source":request.source,"now":chrono::Utc::now().timestamp()}),
    )
    .await?;
    Ok(())
}
async fn readback(db: &Database, request: &Request) -> Result<Reply> {
    let bindings: Vec<IdentityBinding> = db.query_take0_vec("canonical_node_readback",
        "SELECT * FROM identity_binding WHERE provider = 'soulseed' AND provider_subject = $soul_id",
        serde_json::json!({"soul_id":request.soul_id})).await?;
    if bindings.is_empty() && request.operation == Operation::Read {
        return Ok(Reply::Absent {
            soul_id: request.soul_id.clone(),
        });
    }
    let binding = bindings
        .first()
        .filter(|binding| {
            bindings.len() == 1
                && binding.is_active()
                && binding.canonical_source.as_ref() == Some(&request.source)
        })
        .ok_or(AuthError::PermissionDenied)?;
    let actor: ActorIdentity = db
        .find_record_by_field(
            "actor_identity",
            "id",
            &format!(
                "actor_identity:{}",
                crate::utils::record_id::record_id_key_to_string(&binding.actor_identity_id)
            ),
        )
        .await?
        .ok_or(AuthError::PermissionDenied)?;
    if actor.subject_key.trim().is_empty()
        || actor.identity_source != "soulseed"
        || actor.actor_kind != ActorKind::AiActor.as_str()
        || !actor.can_authenticate()
    {
        return Err(AuthError::PermissionDenied);
    }
    Ok(Reply::Verified {
        soul_id: request.soul_id.clone(),
        actor_identity_id: format!(
            "actor_identity:{}",
            crate::utils::record_id::record_id_key_to_string(&binding.actor_identity_id)
        ),
        subject_key: actor.subject_key,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    const NODE: &str = "fixture-node";
    const KEY: &[u8] = b"test-only-012345678901234567890123456789";

    fn frame(op: &str, now: i64) -> Request {
        let digest = "a".repeat(64);
        // Use the Node's wire tuple independently of the receiver's enum.
        let bytes =
            serde_json::to_vec(&(CONTRACT, op, NODE, "soul-1", "ai-1", &digest, now)).unwrap();
        let mut signer = Hmac::<Sha256>::new_from_slice(KEY).unwrap();
        signer.update(&bytes);
        let proof = format!("{:x}", signer.finalize().into_bytes());
        serde_json::from_value(serde_json::json!({"contract":CONTRACT,"operation":op,
 "soul_id":"soul-1","verified_at_ms":now,"proof":proof,
 "source":{"node_ref":NODE,"ai_actor_ref":"ai-1","genesis_body_sha256":digest}}))
        .unwrap()
    }
    #[test]
    fn operation_and_exact_original_are_authenticated() {
        let now = 100000;
        for op in ["read", "register"] {
            let mut r = frame(op, now);
            assert!(validate(NODE, KEY, &r, now).is_ok());
            assert!(validate("other", KEY, &r, now).is_err());
            assert!(validate(NODE, b"wrong", &r, now).is_err());
            assert!(validate(NODE, KEY, &r, now + 30001).is_err());
            assert!(validate(NODE, KEY, &r, now - 30001).is_err());
            r.operation = if op == "read" {
                Operation::Register
            } else {
                Operation::Read
            };
            assert!(validate(NODE, KEY, &r, now).is_err());
            for change in [
                "contract",
                "soul",
                "actor",
                "digest",
                "timestamp",
                "proof",
                "node",
            ] {
                let mut r = frame(op, now);
                match change {
                    "contract" => r.contract.push('3'),
                    "soul" => r.soul_id.push('2'),
                    "actor" => r.source.ai_actor_ref.push('2'),
                    "digest" => r.source.genesis_body_sha256 = "b".repeat(64),
                    "timestamp" => r.verified_at_ms += 1,
                    "node" => r.source.node_ref.push('2'),
                    _ => r.proof = "🦀".repeat(16),
                }
                assert!(validate(NODE, KEY, &r, now).is_err());
            }
        }
    }
    #[cfg(unix)]
    #[tokio::test]
    #[ignore = "requires disposable loopback SurrealDB 3.3 via scripts/test-canonical-v2.py"]
    async fn real_registration_and_lost_reply() {
        use tokio::net::UnixStream;
        let mut config = crate::config::Config::test_default();
        let port = std::env::var("TEST_CANONICAL_PORT")
            .unwrap()
            .parse::<u16>()
            .unwrap();
        config.database_url = format!("ws://127.0.0.1:{port}");
        config.database_pass = std::env::var("TEST_CANONICAL_PASS").unwrap();
        config.database_namespace = "test_canonical".into();
        config.database_name = format!("test_{}", uuid::Uuid::new_v4().simple());
        let db = Database::new(&config).await.unwrap();
        let schema = include_str!("../../schema.sql");
        let tables = &schema[schema.find("DEFINE TABLE actor_identity ").unwrap()
            ..schema.find("DEFINE TABLE subject ").unwrap()];
        db.raw_query_no_bind("fixture_schema", tables)
            .await
            .unwrap()
            .check()
            .unwrap();
        async fn counts(db: &Database, n: usize) {
            for table in ["actor_identity", "identity_binding"] {
                let mut q = db
                    .raw_query_no_bind("fixture_count", &format!("SELECT VALUE id FROM {table}"))
                    .await
                    .unwrap()
                    .check()
                    .unwrap();
                let ids: Vec<surrealdb::types::RecordId> = q.take(0).unwrap();
                assert_eq!(ids.len(), n);
            }
        }
        async fn exchange(db: &Database, op: &str, lost: bool) -> serde_json::Value {
            let (server, mut client) = UnixStream::pair().unwrap();
            let mut wire =
                serde_json::to_vec(&frame(op, chrono::Utc::now().timestamp_millis())).unwrap();
            wire.push(b'\n');
            client.write_all(&wire).await.unwrap();
            if lost {
                drop(client);
                assert!(CanonicalNodeIngress::handle(server, db, NODE, KEY)
                    .await
                    .is_err());
                return serde_json::Value::Null;
            }
            CanonicalNodeIngress::handle(server, db, NODE, KEY)
                .await
                .unwrap();
            let mut line = String::new();
            BufReader::new(client).read_line(&mut line).await.unwrap();
            serde_json::from_str(&line).unwrap()
        }
        assert_eq!(
            exchange(&db, "read", false).await,
            serde_json::json!({"status":"absent","soul_id":"soul-1"})
        );
        counts(&db, 0).await;
        exchange(&db, "register", true).await;
        counts(&db, 1).await;
        drop(db);
        let db = Database::new(&config).await.unwrap();
        let verified = exchange(&db, "read", false).await;
        assert_eq!(verified["status"], "verified");
        assert_eq!(verified["soul_id"], "soul-1");
        assert_eq!(exchange(&db, "register", false).await, verified);
        counts(&db, 1).await;
        let mut mismatch = frame("read", 1);
        mismatch.source.genesis_body_sha256 = "b".repeat(64);
        assert!(readback(&db, &mismatch).await.is_err());
        db.raw_query_no_bind(
            "fixture_revoke",
            "UPDATE identity_binding SET revoked_at = 1;",
        )
        .await
        .unwrap()
        .check()
        .unwrap();
        assert!(readback(&db, &frame("read", 1)).await.is_err());
        counts(&db, 1).await;
        // Optional independent Node executable compiled from the OS revision under review.
        if let Some(program) = std::env::var_os("TEST_CANONICAL_NODE_PROBE") {
            let socket = std::env::var_os("TEST_CANONICAL_SOCKET").unwrap();
            let listener = UnixListener::bind(&socket).unwrap();
            let peer_uid = std::fs::metadata(&socket).unwrap().uid();
            let ingress = CanonicalNodeIngress {
                listener,
                peer_uid,
                node: "TEST_ONLY-node".into(),
                key: KEY.to_vec(),
            };
            let (stop, rx) = watch::channel(false);
            let task = tokio::spawn(ingress.run(Arc::new(db.clone()), rx));
            for (mode, n) in [("observe", 1), ("verified", 2), ("verified", 2)] {
                let status = tokio::process::Command::new(&program)
                    .arg(mode)
                    .env_remove("TEST_CANONICAL_PASS")
                    .status()
                    .await
                    .unwrap();
                assert!(status.success());
                counts(&db, n).await;
            }
            stop.send(true).unwrap();
            task.await.unwrap().unwrap();
        }
    }
}
