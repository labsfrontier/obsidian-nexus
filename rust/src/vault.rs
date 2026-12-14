//! Cryptographic Forensic Evidence Vault: RFC 6962 Domain-Separated BLAKE3 Merkle Tree,
//! Ed25519 Signed Tree Heads (STH), and O(log N) Inclusion & Consistency Proofs.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand_chacha::ChaCha20Rng;
use rand_core::{RngCore, SeedableRng};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::{NexusError, Result};
use crate::model::{now_ms, VaultVerifyReport};

/// RFC 6962 leaf domain separation byte (`0x00`).
const LEAF_DOMAIN_PREFIX: u8 = 0x00;

/// RFC 6962 interior node domain separation byte (`0x01`).
const NODE_DOMAIN_PREFIX: u8 = 0x01;

/// Domain separation prefix signed inside every Ed25519 Signed Tree Head (STH).
const STH_SIGNATURE_DOMAIN: &[u8] = b"obsidian-nexus-sth-v1";

/// Hash algorithm label reported in verification outputs.
pub const HASH_ALGORITHM: &str = "BLAKE3-RFC6962";

/// Signature algorithm label reported in verification outputs.
pub const SIGNATURE_ALGORITHM: &str = "Ed25519";

/// Zeroized-on-drop Ed25519 secret seed container.
#[derive(Zeroize, ZeroizeOnDrop)]
struct VaultSecretSeed([u8; 32]);

/// Single append-only evidence record stored inside the cryptographic vault.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultEntry {
    pub index: usize,
    pub category: String,
    pub timestamp_ms: u64,
    pub payload_json: String,
    pub leaf_hash_hex: String,
}

/// Ed25519 Signed Tree Head (STH) anchoring a specific tree size and Merkle root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedTreeHead {
    pub tree_size: usize,
    pub timestamp_ms: u64,
    pub root_hash: [u8; 32],
    pub signature: Vec<u8>,
}

/// O(log N) Merkle inclusion proof for a single leaf index.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InclusionProof {
    pub leaf_index: usize,
    pub tree_size: usize,
    pub leaf_hash: [u8; 32],
    pub audit_path: Vec<[u8; 32]>,
}

/// O(log N) Merkle consistency proof between two historical checkpoints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsistencyProof {
    pub old_size: usize,
    pub new_size: usize,
    pub proof_nodes: Vec<[u8; 32]>,
}

/// Computes the RFC 6962 domain-separated BLAKE3 leaf hash: `BLAKE3(0x00 || payload)`.
pub fn hash_leaf(payload: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&[LEAF_DOMAIN_PREFIX]);
    hasher.update(payload);
    *hasher.finalize().as_bytes()
}

/// Computes the RFC 6962 BLAKE3 interior node hash: `BLAKE3(0x01 || left || right)`.
pub fn hash_node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&[NODE_DOMAIN_PREFIX]);
    hasher.update(left);
    hasher.update(right);
    *hasher.finalize().as_bytes()
}

/// Computes the RFC 6962 empty-tree hash (`BLAKE3(b"")`).
pub fn empty_tree_root() -> [u8; 32] {
    *blake3::hash(b"").as_bytes()
}

/// Returns the largest power of two strictly less than `n` (for `n >= 2`).
fn largest_power_of_two_less_than(n: usize) -> usize {
    let shift = usize::BITS - 1 - (n - 1).leading_zeros();
    1usize << shift
}

/// Computes the RFC 6962 Merkle Tree Hash `MTH(leaves)` recursively.
pub fn compute_merkle_root(leaf_hashes: &[[u8; 32]]) -> [u8; 32] {
    match leaf_hashes.len() {
        0 => empty_tree_root(),
        1 => leaf_hashes[0],
        n => {
            let k = largest_power_of_two_less_than(n);
            let left = compute_merkle_root(&leaf_hashes[..k]);
            let right = compute_merkle_root(&leaf_hashes[k..]);
            hash_node(&left, &right)
        }
    }
}

/// Generates an RFC 6962 Section 2.1.1 inclusion audit path for `leaf_index` in `leaf_hashes`.
pub fn generate_inclusion_path(leaf_hashes: &[[u8; 32]], leaf_index: usize) -> Vec<[u8; 32]> {
    let n = leaf_hashes.len();
    if n <= 1 || leaf_index >= n {
        return Vec::new();
    }
    let k = largest_power_of_two_less_than(n);
    if leaf_index < k {
        let mut path = generate_inclusion_path(&leaf_hashes[..k], leaf_index);
        path.push(compute_merkle_root(&leaf_hashes[k..]));
        path
    } else {
        let mut path = generate_inclusion_path(&leaf_hashes[k..], leaf_index - k);
        path.push(compute_merkle_root(&leaf_hashes[..k]));
        path
    }
}

/// Verifies an RFC 6962 inclusion proof in constant time against `expected_root`.
pub fn verify_inclusion_proof(proof: &InclusionProof, expected_root: &[u8; 32]) -> bool {
    if proof.tree_size == 0 || proof.leaf_index >= proof.tree_size {
        return false;
    }
    let Some(reconstructed) = reconstruct_inclusion_root(
        proof.leaf_hash,
        proof.leaf_index,
        proof.tree_size,
        &proof.audit_path,
    ) else {
        return false;
    };
    bool::from(reconstructed.ct_eq(expected_root))
}

fn reconstruct_inclusion_root(
    leaf_hash: [u8; 32],
    leaf_index: usize,
    tree_size: usize,
    audit_path: &[[u8; 32]],
) -> Option<[u8; 32]> {
    if tree_size == 1 {
        return (leaf_index == 0 && audit_path.is_empty()).then_some(leaf_hash);
    }
    let (sibling, rest) = audit_path.split_last()?;
    let k = largest_power_of_two_less_than(tree_size);
    if leaf_index < k {
        let left = reconstruct_inclusion_root(leaf_hash, leaf_index, k, rest)?;
        Some(hash_node(&left, sibling))
    } else {
        let right = reconstruct_inclusion_root(leaf_hash, leaf_index - k, tree_size - k, rest)?;
        Some(hash_node(sibling, &right))
    }
}

/// Generates an RFC 6962 consistency proof from `old_size` to `leaf_hashes.len()`.
pub fn generate_consistency_path(leaf_hashes: &[[u8; 32]], old_size: usize) -> Vec<[u8; 32]> {
    let new_size = leaf_hashes.len();
    if old_size == 0 || old_size >= new_size {
        return Vec::new();
    }
    subproof(old_size, leaf_hashes, true)
}

fn subproof(m: usize, leaves: &[[u8; 32]], complete_subtree: bool) -> Vec<[u8; 32]> {
    let n = leaves.len();
    if m == n {
        if complete_subtree {
            Vec::new()
        } else {
            vec![compute_merkle_root(leaves)]
        }
    } else {
        let k = largest_power_of_two_less_than(n);
        if m <= k {
            let mut nodes = subproof(m, &leaves[..k], complete_subtree);
            nodes.push(compute_merkle_root(&leaves[k..]));
            nodes
        } else {
            let mut nodes = subproof(m - k, &leaves[k..], false);
            nodes.push(compute_merkle_root(&leaves[..k]));
            nodes
        }
    }
}

/// Verifies an RFC 6962 consistency proof in constant time between two signed checkpoints.
pub fn verify_consistency_proof(
    proof: &ConsistencyProof,
    old_root: &[u8; 32],
    new_root: &[u8; 32],
) -> bool {
    if proof.old_size == 0 || proof.old_size > proof.new_size {
        return false;
    }
    if proof.old_size == proof.new_size {
        return proof.proof_nodes.is_empty() && bool::from(old_root.ct_eq(new_root));
    }
    let Some((rec_old, rec_new)) = reconstruct_consistency(
        proof.old_size,
        proof.new_size,
        true,
        *old_root,
        &proof.proof_nodes,
    ) else {
        return false;
    };
    bool::from(rec_old.ct_eq(old_root)) && bool::from(rec_new.ct_eq(new_root))
}

fn reconstruct_consistency(
    m: usize,
    n: usize,
    complete_subtree: bool,
    old_root: [u8; 32],
    nodes: &[[u8; 32]],
) -> Option<([u8; 32], [u8; 32])> {
    if m == n {
        if complete_subtree {
            return nodes.is_empty().then_some((old_root, old_root));
        }
        return (nodes.len() == 1).then(|| (nodes[0], nodes[0]));
    }
    let (sibling, rest) = nodes.split_last()?;
    let k = largest_power_of_two_less_than(n);
    if m <= k {
        let (old_h, new_left) = reconstruct_consistency(m, k, complete_subtree, old_root, rest)?;
        Some((old_h, hash_node(&new_left, sibling)))
    } else {
        let (old_right, new_right) = reconstruct_consistency(m - k, n - k, false, old_root, rest)?;
        Some((hash_node(sibling, &old_right), hash_node(sibling, &new_right)))
    }
}

fn sth_signing_bytes(tree_size: usize, timestamp_ms: u64, root_hash: &[u8; 32]) -> Vec<u8> {
    let mut message = Vec::with_capacity(STH_SIGNATURE_DOMAIN.len() + 8 + 8 + 32);
    message.extend_from_slice(STH_SIGNATURE_DOMAIN);
    message.extend_from_slice(&(tree_size as u64).to_be_bytes());
    message.extend_from_slice(&timestamp_ms.to_be_bytes());
    message.extend_from_slice(root_hash);
    message
}

/// Append-only cryptographic forensic evidence vault backed by BLAKE3 + Ed25519.
pub struct EvidenceVault {
    secret_seed: VaultSecretSeed,
    verifying_key: VerifyingKey,
    entries: Vec<VaultEntry>,
    leaf_hashes: Vec<[u8; 32]>,
    checkpoints: Vec<SignedTreeHead>,
}

impl EvidenceVault {
    /// Creates a new evidence vault with a deterministic seed (ideal for reproducible tests)
    /// or fresh CSPRNG seed when `seed` is `None`.
    pub fn new(seed: Option<u64>) -> Result<Self> {
        let mut key_bytes = [0u8; 32];
        if let Some(s) = seed {
            let mut rng = ChaCha20Rng::seed_from_u64(s ^ 0x4F42_5349_4449_414E);
            rng.fill_bytes(&mut key_bytes);
        } else {
            rand_core::OsRng.fill_bytes(&mut key_bytes);
        }
        let signing_key = SigningKey::from_bytes(&key_bytes);
        let verifying_key = signing_key.verifying_key();
        let secret_seed = VaultSecretSeed(key_bytes);
        key_bytes.zeroize();

        let mut vault = Self {
            secret_seed,
            verifying_key,
            entries: Vec::new(),
            leaf_hashes: Vec::new(),
            checkpoints: Vec::new(),
        };
        vault.append_json(
            "VAULT_GENESIS",
            &serde_json::json!({
                "engine": crate::model::ENGINE_NAME,
                "author": crate::model::AUTHOR_NAME,
                "hash_algorithm": HASH_ALGORITHM,
                "signature_algorithm": SIGNATURE_ALGORITHM,
            }),
        )?;
        vault.record_checkpoint();
        vault.append_json(
            "POLICY_SEAL",
            &serde_json::json!({
                "mode": "digital-twin-defensive-only",
                "rfc": "RFC6962",
            }),
        )?;
        vault.record_checkpoint();
        Ok(vault)
    }

    /// Appends a serializable forensic record to the vault and returns its leaf index.
    pub fn append_json<T: Serialize>(&mut self, category: &str, value: &T) -> Result<usize> {
        let payload_json = serde_json::to_string(value)?;
        let ts = now_ms();
        let index = self.entries.len();
        let canonical = format!("{index}|{category}|{ts}|{payload_json}");
        let leaf_hash = hash_leaf(canonical.as_bytes());

        self.entries.push(VaultEntry {
            index,
            category: category.to_string(),
            timestamp_ms: ts,
            payload_json,
            leaf_hash_hex: hex::encode(leaf_hash),
        });
        self.leaf_hashes.push(leaf_hash);

        let size = self.leaf_hashes.len();
        if size > 1 && (size.is_power_of_two() || size.is_multiple_of(16)) {
            self.record_checkpoint();
        }
        Ok(index)
    }

    /// Signs and stores a new Ed25519 Signed Tree Head (STH) checkpoint if the tree grew.
    pub fn record_checkpoint(&mut self) -> SignedTreeHead {
        let size = self.leaf_hashes.len();
        if let Some(last) = self.checkpoints.last() {
            if last.tree_size == size {
                return last.clone();
            }
        }
        let sth = self.sign_current_sth();
        self.checkpoints.push(sth.clone());
        sth
    }

    /// Produces a fresh Ed25519 Signed Tree Head for the current Merkle root.
    pub fn sign_current_sth(&self) -> SignedTreeHead {
        let tree_size = self.leaf_hashes.len();
        let timestamp_ms = now_ms();
        let root_hash = compute_merkle_root(&self.leaf_hashes);
        let msg = sth_signing_bytes(tree_size, timestamp_ms, &root_hash);
        let signing_key = SigningKey::from_bytes(&self.secret_seed.0);
        let sig = signing_key.sign(&msg);
        SignedTreeHead {
            tree_size,
            timestamp_ms,
            root_hash,
            signature: sig.to_bytes().to_vec(),
        }
    }

    /// Returns the number of entries stored in the vault.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if the vault contains zero entries.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns the current 32-byte Merkle root hash.
    pub fn root_hash(&self) -> [u8; 32] {
        compute_merkle_root(&self.leaf_hashes)
    }

    /// Returns the current Merkle root hash as lowercase hex.
    pub fn root_hash_hex(&self) -> String {
        hex::encode(self.root_hash())
    }

    /// Returns the Ed25519 public verifying key bytes as lowercase hex.
    pub fn public_key_hex(&self) -> String {
        hex::encode(self.verifying_key.to_bytes())
    }

    /// Generates an O(log N) inclusion proof for `leaf_index`.
    pub fn inclusion_proof(&self, leaf_index: usize) -> Result<InclusionProof> {
        let leaf_hash = *self
            .leaf_hashes
            .get(leaf_index)
            .ok_or_else(|| NexusError::NotFound(format!("vault leaf index {leaf_index}")))?;
        Ok(InclusionProof {
            leaf_index,
            tree_size: self.leaf_hashes.len(),
            leaf_hash,
            audit_path: generate_inclusion_path(&self.leaf_hashes, leaf_index),
        })
    }

    /// Generates an O(log N) consistency proof from `old_size` to current `tree_size`.
    pub fn consistency_proof(&self, old_size: usize) -> Result<ConsistencyProof> {
        let new_size = self.leaf_hashes.len();
        if old_size == 0 || old_size > new_size {
            return Err(NexusError::InvalidInput(format!(
                "invalid consistency bounds: old_size={old_size}, new_size={new_size}"
            )));
        }
        Ok(ConsistencyProof {
            old_size,
            new_size,
            proof_nodes: generate_consistency_path(&self.leaf_hashes, old_size),
        })
    }

    /// Verifies an Ed25519 Signed Tree Head signature.
    pub fn verify_sth(&self, sth: &SignedTreeHead) -> bool {
        let Ok(sig_bytes) = <[u8; 64]>::try_from(sth.signature.as_slice()) else {
            return false;
        };
        let signature = Signature::from_bytes(&sig_bytes);
        let msg = sth_signing_bytes(sth.tree_size, sth.timestamp_ms, &sth.root_hash);
        self.verifying_key.verify(&msg, &signature).is_ok()
    }

    /// Mutates a stored entry's payload directly to validate tamper-detection guarantees.
    pub fn corrupt_entry_payload_for_audit(&mut self, index: usize, forged_payload: &str) -> bool {
        if let Some(entry) = self.entries.get_mut(index) {
            entry.payload_json = forged_payload.to_string();
            true
        } else {
            false
        }
    }

    /// Runs full cryptographic verification of every leaf hash, O(log N) inclusion proof,
    /// Ed25519 STH signature, and O(log N) historical consistency proofs across checkpoints.
    pub fn verify_vault(&mut self) -> VaultVerifyReport {
        let latest_sth = self.record_checkpoint();
        let entry_count = self.entries.len();
        let signature_valid = self.verify_sth(&latest_sth);
        let computed_root = compute_merkle_root(&self.leaf_hashes);
        let root_matches_sth = bool::from(computed_root.ct_eq(&latest_sth.root_hash));

        let mut tamper_detected = !signature_valid || !root_matches_sth;
        let mut inclusion_proofs_checked = 0usize;

        for (idx, entry) in self.entries.iter().enumerate() {
            let canonical = format!(
                "{}|{}|{}|{}",
                entry.index, entry.category, entry.timestamp_ms, entry.payload_json
            );
            let recomputed_leaf = hash_leaf(canonical.as_bytes());
            let stored_leaf_ok = self
                .leaf_hashes
                .get(idx)
                .is_some_and(|stored| bool::from(recomputed_leaf.ct_eq(stored)));
            if !stored_leaf_ok {
                tamper_detected = true;
                break;
            }
            let proof = InclusionProof {
                leaf_index: idx,
                tree_size: entry_count,
                leaf_hash: recomputed_leaf,
                audit_path: generate_inclusion_path(&self.leaf_hashes, idx),
            };
            if !verify_inclusion_proof(&proof, &latest_sth.root_hash) {
                tamper_detected = true;
                break;
            }
            inclusion_proofs_checked += 1;
        }

        let mut consistency_proofs_checked = 0usize;
        let mut consistency_valid = true;
        if self.checkpoints.len() >= 2 {
            for pair in self.checkpoints.windows(2) {
                let older = &pair[0];
                let newer = &pair[1];
                if !self.verify_sth(older) || !self.verify_sth(newer) {
                    consistency_valid = false;
                    tamper_detected = true;
                    break;
                }
                let slice_new = &self.leaf_hashes[..newer.tree_size];
                let proof = ConsistencyProof {
                    old_size: older.tree_size,
                    new_size: newer.tree_size,
                    proof_nodes: generate_consistency_path(slice_new, older.tree_size),
                };
                if !verify_consistency_proof(&proof, &older.root_hash, &newer.root_hash) {
                    consistency_valid = false;
                    tamper_detected = true;
                    break;
                }
                consistency_proofs_checked += 1;
            }
        }

        let valid = signature_valid && root_matches_sth && consistency_valid && !tamper_detected;
        let detail = if valid {
            format!(
                "Verified {entry_count} entries, {inclusion_proofs_checked} inclusion proofs, \
                 {consistency_proofs_checked} consistency proofs, and Ed25519 STH"
            )
        } else {
            format!(
                "TAMPER DETECTED: signature_valid={signature_valid}, \
                 root_matches_sth={root_matches_sth}, consistency_valid={consistency_valid}"
            )
        };

        VaultVerifyReport {
            valid,
            entry_count,
            root_hash_hex: hex::encode(latest_sth.root_hash),
            sth_signature_hex: hex::encode(&latest_sth.signature),
            public_key_hex: self.public_key_hex(),
            sth_timestamp_ms: latest_sth.timestamp_ms,
            signature_valid,
            inclusion_proofs_checked,
            consistency_proof_checked: consistency_valid && consistency_proofs_checked > 0,
            consistency_proofs_checked,
            tamper_detected,
            hash_algorithm: HASH_ALGORITHM.into(),
            signature_algorithm: SIGNATURE_ALGORITHM.into(),
            detail,
        }
    }
}
