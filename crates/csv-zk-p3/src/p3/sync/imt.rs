use p3_field::{PrimeCharacteristicRing, PrimeField32};

use crate::p3::hash::{
    compress4_digest, digest_lt, hash_domain, Digest, DOM_IMT_NODE, IMT_DEPTH, ZERO_DIGEST,
};
use crate::p3::Val;

use super::{
    digest_key, imt_digest_leaf, max_digest, MAX_IMT_LEAVES, MAX_IMT_NULLIFIERS,
};

/// Full 248-bit IMT non-membership proof against `VerifiedEpoch.imt_root()`.
/// When `spent_nullifiers` exceeds a single depth-7 shard (`16,383`), `bucket_path`
/// authenticates the bucket's interval root into the top-level `imt_root`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DigestNonMemProof {
    pub lo: Digest,
    pub hi: Digest,
    pub path: [([Digest; 4], usize); IMT_DEPTH],
    pub bucket_path: Option<([([Digest; 4], usize); IMT_DEPTH], usize, usize)>,
}

fn walk_4ary_path(mut cur: Digest, path: &[([Digest; 4], usize); IMT_DEPTH]) -> Option<Digest> {
    for (lvl, &(children, idx)) in path.iter().enumerate() {
        if idx >= 4 || children[idx] != cur {
            return None;
        }
        cur = compress4_digest(
            &children[0],
            &children[1],
            &children[2],
            &children[3],
            lvl as u32,
        );
    }
    Some(cur)
}

/// Binds `num_buckets` and `top_root` into a single sharded IMT root commitment.
pub fn sharded_imt_commitment(num_buckets: usize, top_root: &Digest) -> Digest {
    let mut inputs = Vec::with_capacity(9);
    inputs.push(Val::from_u32(num_buckets as u32));
    inputs.extend_from_slice(top_root);
    hash_domain(DOM_IMT_NODE, &inputs)
}

/// Verifies a `DigestNonMemProof` locally against `imt_root` using `compress4_digest`,
/// deriving `bucket_idx` from the authenticated Merkle path and verifying `num_buckets` binding.
pub fn verify_digest_nonmem(proof: &DigestNonMemProof, nf: &Digest, imt_root: &Digest) -> bool {
    if !digest_lt(&proof.lo, nf) || !digest_lt(nf, &proof.hi) {
        return false;
    }
    let Some(bucket_root) = walk_4ary_path(imt_digest_leaf(&proof.lo, &proof.hi), &proof.path) else {
        return false;
    };
    match &proof.bucket_path {
        None => &bucket_root == imt_root,
        Some((top_path, bucket_idx, num_buckets)) => {
            if *num_buckets <= 1 || *bucket_idx >= *num_buckets {
                return false;
            }
            let mut derived_idx = 0usize;
            for (lvl, &(_, idx)) in top_path.iter().enumerate() {
                if idx >= 4 {
                    return false;
                }
                derived_idx += idx << (2 * lvl);
            }
            if derived_idx != *bucket_idx {
                return false;
            }
            if (nf[0].as_canonical_u32() as usize) % *num_buckets != derived_idx {
                return false;
            }
            match walk_4ary_path(bucket_root, top_path) {
                Some(top_root) => &sharded_imt_commitment(*num_buckets, &top_root) == imt_root,
                None => false,
            }
        }
    }
}

/// Sharded cumulative interval IMT data stored in [`SealedPqEpoch`].
#[derive(Clone, Debug)]
pub struct ShardedIntervalImt {
    pub num_buckets: usize,
    pub bucket_intervals: Vec<Vec<(Digest, Digest)>>,
    pub bucket_paths: Vec<Vec<[([Digest; 4], usize); IMT_DEPTH]>>,
    pub top_paths: Vec<[([Digest; 4], usize); IMT_DEPTH]>,
}

/// Computes a sharded 4-ary note-commitment root (`16,384` leaves per depth-7 shard),
/// returning `(overall_note_root, shard_roots)`. Each `shard_root` is directly
/// compatible with `SpendImt4Air` (`IMT_DEPTH = 7`).
pub fn compute_sharded_note_root(notes: &[Digest]) -> Result<(Digest, Vec<Digest>), &'static str> {
    if notes.is_empty() {
        let (r, _) = build_digest_4ary_tree(&[])?;
        return Ok((r, vec![r]));
    }
    let mut shard_roots = Vec::with_capacity(notes.len().div_ceil(MAX_IMT_LEAVES));
    for chunk in notes.chunks(MAX_IMT_LEAVES) {
        let (r, _) = build_digest_4ary_tree(chunk)?;
        shard_roots.push(r);
    }
    if shard_roots.len() == 1 {
        Ok((shard_roots[0], shard_roots))
    } else {
        let (top_root, _) = build_digest_4ary_tree(&shard_roots)?;
        Ok((top_root, shard_roots))
    }
}

/// Builds a sharded cumulative interval IMT over `nfs`.
/// Uses 1 shard when `nfs.len() <= MAX_IMT_NULLIFIERS` (`16,383`) and automatically
/// scales to `16, 64, 256, 1024, 4096, 16384` buckets as cumulative nullifiers grow.
pub fn build_sharded_interval_imt(
    nfs: &[Digest],
) -> Result<(Digest, ShardedIntervalImt), &'static str> {
    if nfs.len() <= MAX_IMT_NULLIFIERS {
        let (root, intervals, paths) = build_interval_imt(nfs)?;
        return Ok((
            root,
            ShardedIntervalImt {
                num_buckets: 1,
                bucket_intervals: vec![intervals],
                bucket_paths: vec![paths],
                top_paths: Vec::new(),
            },
        ));
    }
    for num_buckets in [16usize, 64, 256, 1024, 4096, MAX_IMT_LEAVES] {
        let mut buckets: Vec<Vec<Digest>> = vec![Vec::new(); num_buckets];
        for &nf in nfs {
            let b = (nf[0].as_canonical_u32() as usize) % num_buckets;
            buckets[b].push(nf);
        }
        if buckets.iter().any(|b| b.len() > MAX_IMT_NULLIFIERS) {
            continue;
        }
        let mut bucket_roots = Vec::with_capacity(num_buckets);
        let mut bucket_intervals = Vec::with_capacity(num_buckets);
        let mut bucket_paths = Vec::with_capacity(num_buckets);
        for b in &buckets {
            let (r, ivs, ps) = build_interval_imt(b)?;
            bucket_roots.push(r);
            bucket_intervals.push(ivs);
            bucket_paths.push(ps);
        }
        let (top_root, top_paths) = build_digest_4ary_tree(&bucket_roots)?;
        let committed_root = sharded_imt_commitment(num_buckets, &top_root);
        return Ok((
            committed_root,
            ShardedIntervalImt {
                num_buckets,
                bucket_intervals,
                bucket_paths,
                top_paths,
            },
        ));
    }
    Err("nullifier set exceeds sharded IMT capacity")
}


pub fn build_interval_imt(
    nfs: &[Digest],
) -> Result<(Digest, Vec<(Digest, Digest)>, Vec<[([Digest; 4], usize); IMT_DEPTH]>), &'static str> {
    if nfs.len() > MAX_IMT_NULLIFIERS {
        return Err("nullifier set exceeds depth-7 4-ary IMT capacity (16,383)");
    }
    let max_d = max_digest();
    let mut keys: Vec<Digest> = Vec::with_capacity(nfs.len() + 2);
    keys.push(ZERO_DIGEST);
    for &nf in nfs {
        if nf == ZERO_DIGEST || nf == max_d {
            return Err("nullifier equals sentinel bound");
        }
        keys.push(nf);
    }
    keys.push(max_d);
    keys.sort_by_key(digest_key);
    for w in keys.windows(2) {
        if w[0] == w[1] {
            return Err("duplicate nullifier in epoch");
        }
    }

    let intervals: Vec<(Digest, Digest)> = keys.windows(2).map(|w| (w[0], w[1])).collect();
    let leaves: Vec<Digest> = intervals
        .iter()
        .map(|(lo, hi)| imt_digest_leaf(lo, hi))
        .collect();
    let (imt_root, paths) = build_digest_4ary_tree(&leaves)?;
    Ok((imt_root, intervals, paths))
}


pub fn build_digest_4ary_tree(
    leaves: &[Digest],
) -> Result<(Digest, Vec<[([Digest; 4], usize); IMT_DEPTH]>), &'static str> {
    if leaves.len() > MAX_IMT_LEAVES {
        return Err("IMT leaves exceed depth-7 4-ary capacity (16,384)");
    }
    let n = leaves.len().max(1);
    let mut paths = vec![[([ZERO_DIGEST; 4], 0usize); IMT_DEPTH]; n];
    let mut level = leaves.to_vec();
    if level.is_empty() {
        level.push(ZERO_DIGEST);
    }

    let mut leaf_pos: Vec<usize> = (0..n).collect();

    for lvl in 0..IMT_DEPTH {
        let padded_len = level.len().next_multiple_of(4);
        level.resize(padded_len, ZERO_DIGEST);
        let mut next_level = Vec::with_capacity(padded_len / 4);
        for chunk in level.chunks_exact(4) {
            next_level.push(compress4_digest(
                &chunk[0],
                &chunk[1],
                &chunk[2],
                &chunk[3],
                lvl as u32,
            ));
        }
        for (leaf_idx, pos) in leaf_pos.iter_mut().enumerate() {
            let group = *pos / 4;
            let offset = *pos % 4;
            let base = group * 4;
            let children = [
                level[base],
                level[base + 1],
                level[base + 2],
                level[base + 3],
            ];
            paths[leaf_idx][lvl] = (children, offset);
            *pos = group;
        }
        level = next_level;
    }
    if level.len() != 1 {
        return Err("IMT tree did not reduce to a single root");
    }
    Ok((level[0], paths))
}
