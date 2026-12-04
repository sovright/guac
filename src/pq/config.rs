use std::{collections::HashSet, fmt, sync::Arc};

use url::Url;
use vole_in_rust::{act, ihat, uov};

use crate::{
    Error,
    pq::{derive_act_ctx, derive_ctx_iss, derive_ctx_red},
    protocol::{NO_ENDORSEMENT, VOLE_IHAT, digest, put_vector},
};

const DEFAULT_RETENTION: u64 = 86_400;

/// Public parameters published by a post-quantum Anchor (UOV `ov-Ip-pkc` key).
#[derive(Clone)]
pub struct PqAnchorConfig {
    pub(crate) key_bytes: Box<uov::PublicKeyBytes>,
    pub(crate) key: Arc<uov::PublicKey>,
    pub(crate) epoch: Vec<u8>,
}

impl PqAnchorConfig {
    /// Builds an Anchor configuration from a compressed 46,591-byte UOV public key.
    pub fn new(public_key: &[u8], epoch: Vec<u8>) -> Result<Self, Error> {
        let key_bytes: uov::PublicKeyBytes = public_key
            .try_into()
            .map_err(|_| Error::Configuration("invalid UOV public key length"))?;
        let key_bytes = Box::new(key_bytes);
        let key = Arc::new(uov::PublicKey::from_bytes(&key_bytes));
        Self::from_parts(key_bytes, key, epoch)
    }

    pub(crate) fn from_parts(
        key_bytes: Box<uov::PublicKeyBytes>,
        key: Arc<uov::PublicKey>,
        epoch: Vec<u8>,
    ) -> Result<Self, Error> {
        if epoch.is_empty() || epoch.len() > usize::from(u16::MAX) {
            return Err(Error::Configuration("epoch must be 1..=65535 bytes"));
        }
        Ok(Self {
            key_bytes,
            key,
            epoch,
        })
    }

    pub fn public_key(&self) -> &uov::PublicKeyBytes {
        &self.key_bytes
    }

    pub fn public_key_digest(&self) -> &uov::PublicKeyDigest {
        self.key.digest()
    }

    pub fn epoch(&self) -> &[u8] {
        &self.epoch
    }

    pub fn ctx_iss(&self) -> ihat::Context {
        derive_ctx_iss(&self.epoch)
    }

    pub(crate) fn fingerprint(&self) -> [u8; 32] {
        let mut bytes = self.key.digest().to_vec();
        put_vector(&mut bytes, &self.epoch);
        digest(&bytes)
    }
}

impl PartialEq for PqAnchorConfig {
    fn eq(&self, other: &Self) -> bool {
        self.key.digest() == other.key.digest() && self.epoch == other.epoch
    }
}

impl Eq for PqAnchorConfig {}

impl fmt::Debug for PqAnchorConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PqAnchorConfig")
            .field("public_key_digest", self.key.digest())
            .field("epoch", &self.epoch)
            .finish()
    }
}

/// Ordered set of 1..=64 distinct PQ Anchor public keys for one issuance epoch.
#[derive(Clone)]
pub struct PqAnchorSet {
    pub(crate) keys: Vec<Arc<uov::PublicKey>>,
    pub(crate) epoch: Vec<u8>,
}

impl PqAnchorSet {
    /// Builds an Anchor set from compressed 46,591-byte UOV public keys.
    pub fn new(public_keys: &[&[u8]], epoch: Vec<u8>) -> Result<Self, Error> {
        if public_keys.is_empty() || public_keys.len() > ihat::MAX_ANCHORS {
            return Err(Error::Configuration(
                "PQ Anchor set must have 1..=64 public keys",
            ));
        }
        if epoch.is_empty() || epoch.len() > usize::from(u16::MAX) {
            return Err(Error::Configuration("epoch must be 1..=65535 bytes"));
        }
        let mut keys = Vec::with_capacity(public_keys.len());
        let mut seen = HashSet::with_capacity(public_keys.len());
        for raw in public_keys {
            let pk_bytes: uov::PublicKeyBytes = (*raw)
                .try_into()
                .map_err(|_| Error::Configuration("invalid UOV public key length"))?;
            let pk = Arc::new(uov::PublicKey::from_bytes(&pk_bytes));
            if !seen.insert(*pk.digest()) {
                return Err(Error::Configuration("duplicate Anchor public key"));
            }
            keys.push(pk);
        }
        Ok(Self { keys, epoch })
    }

    /// Builds an Anchor set from already-expanded [`PqAnchorConfig`]s sharing an epoch.
    pub fn from_configs(configs: &[&PqAnchorConfig]) -> Result<Self, Error> {
        if configs.is_empty() || configs.len() > ihat::MAX_ANCHORS {
            return Err(Error::Configuration(
                "PQ Anchor set must have 1..=64 public keys",
            ));
        }
        let epoch = configs[0].epoch.clone();
        let mut keys = Vec::with_capacity(configs.len());
        let mut seen = HashSet::with_capacity(configs.len());
        for cfg in configs {
            if cfg.epoch != epoch {
                return Err(Error::Configuration(
                    "all Anchor configs in a set must share an epoch",
                ));
            }
            if !seen.insert(*cfg.key.digest()) {
                return Err(Error::Configuration("duplicate Anchor public key"));
            }
            keys.push(Arc::clone(&cfg.key));
        }
        Ok(Self { keys, epoch })
    }

    pub fn len(&self) -> usize {
        self.keys.len()
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    pub fn epoch(&self) -> &[u8] {
        &self.epoch
    }

    pub fn ctx_iss(&self) -> ihat::Context {
        derive_ctx_iss(&self.epoch)
    }

    pub(crate) fn as_ihat_set(&self) -> Result<ihat::AnchorSet<'_>, Error> {
        let refs: Vec<&uov::PublicKey> = self.keys.iter().map(Arc::as_ref).collect();
        ihat::AnchorSet::new(refs).map_err(Error::Configuration)
    }
}

impl PartialEq for PqAnchorSet {
    fn eq(&self, other: &Self) -> bool {
        self.epoch == other.epoch
            && self.keys.len() == other.keys.len()
            && self
                .keys
                .iter()
                .zip(&other.keys)
                .all(|(a, b)| a.digest() == b.digest())
    }
}

impl Eq for PqAnchorSet {}

impl fmt::Debug for PqAnchorSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PqAnchorSet")
            .field("count", &self.keys.len())
            .field("epoch", &self.epoch)
            .finish()
    }
}

/// Whether a PQ Moderator requires a VOLE-IHAT endorsement at issuance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PqEndorsementPolicy {
    Required(PqAnchorSet),
    NotRequired,
}

impl PqEndorsementPolicy {
    pub fn protocol_type(&self) -> u16 {
        match self {
            Self::Required(_) => VOLE_IHAT,
            Self::NotRequired => NO_ENDORSEMENT,
        }
    }
}

/// Public parameters published by a post-quantum Moderator.
#[derive(Clone)]
pub struct PqModeratorConfig {
    pub(crate) key_bytes: Box<uov::PublicKeyBytes>,
    pub(crate) key: Arc<uov::PublicKey>,
    pub(crate) key_id: [u8; 32],
    pub(crate) endpoint: Url,
    pub(crate) context: Vec<u8>,
    pub(crate) endorsements: PqEndorsementPolicy,
    pub(crate) retention: u64,
}

impl PqModeratorConfig {
    pub fn new(
        public_key: &[u8],
        endpoint: Url,
        context: Vec<u8>,
        endorsements: PqEndorsementPolicy,
    ) -> Result<Self, Error> {
        let key_bytes: uov::PublicKeyBytes = public_key
            .try_into()
            .map_err(|_| Error::Configuration("invalid UOV public key length"))?;
        let key_bytes = Box::new(key_bytes);
        let key = Arc::new(uov::PublicKey::from_bytes(&key_bytes));
        Self::from_parts(key_bytes, key, endpoint, context, endorsements)
    }

    pub(crate) fn from_parts(
        key_bytes: Box<uov::PublicKeyBytes>,
        key: Arc<uov::PublicKey>,
        endpoint: Url,
        context: Vec<u8>,
        endorsements: PqEndorsementPolicy,
    ) -> Result<Self, Error> {
        validate_endpoint(&endpoint)?;
        if context.len() > usize::from(u16::MAX) - 1 {
            return Err(Error::Configuration("context exceeds 65534 bytes"));
        }
        let key_id = *key.digest();
        Ok(Self {
            key_bytes,
            key,
            key_id,
            endpoint,
            context,
            endorsements,
            retention: DEFAULT_RETENTION,
        })
    }

    pub fn with_retention(mut self, retention: u64) -> Self {
        self.retention = retention;
        self
    }

    pub fn public_key(&self) -> &uov::PublicKeyBytes {
        &self.key_bytes
    }

    pub fn key_id(&self) -> [u8; 32] {
        self.key_id
    }

    pub fn endpoint(&self) -> &Url {
        &self.endpoint
    }

    pub fn context(&self) -> &[u8] {
        &self.context
    }

    pub fn endorsements(&self) -> &PqEndorsementPolicy {
        &self.endorsements
    }

    pub fn retention(&self) -> u64 {
        self.retention
    }

    pub fn act_ctx(&self) -> act::Context {
        derive_act_ctx(self.endpoint.as_str(), &self.context)
    }

    pub fn ihat_ctx_red(&self) -> ihat::Context {
        derive_ctx_red(self.endpoint.as_str(), &self.context)
    }

    pub(crate) fn fingerprint(&self) -> [u8; 32] {
        let mut bytes = self.key_id.to_vec();
        put_vector(&mut bytes, self.endpoint.as_str().as_bytes());
        put_vector(&mut bytes, &self.context);
        digest(&bytes)
    }
}

impl PartialEq for PqModeratorConfig {
    fn eq(&self, other: &Self) -> bool {
        self.key_id == other.key_id
            && self.endpoint == other.endpoint
            && self.context == other.context
            && self.endorsements == other.endorsements
            && self.retention == other.retention
    }
}

impl Eq for PqModeratorConfig {}

impl fmt::Debug for PqModeratorConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PqModeratorConfig")
            .field("key_id", &self.key_id)
            .field("endpoint", &self.endpoint)
            .field("context", &self.context)
            .field("endorsements", &self.endorsements)
            .field("retention", &self.retention)
            .finish()
    }
}

fn validate_endpoint(endpoint: &Url) -> Result<(), Error> {
    if endpoint.scheme() != "https" || !endpoint.has_host() {
        return Err(Error::Configuration("endpoint must be an https URL"));
    }
    if !endpoint.username().is_empty()
        || endpoint.password().is_some()
        || endpoint.fragment().is_some()
    {
        return Err(Error::Configuration(
            "endpoint must not contain credentials or a fragment",
        ));
    }
    Ok(())
}
