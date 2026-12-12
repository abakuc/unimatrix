//! SHA-256 binary history-tree relationships (RFC 9162 section 2.1).
//! Roots must be selected independently; a relationship is not a signed checkpoint.
use crate::{Error, MAX_OBJECT};
use sha2::{Digest, Sha256};
use std::{fmt, str::FromStr};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MerkleHash([u8; 32]);
impl MerkleHash {
    pub fn bytes(&self) -> &[u8; 32] {
        &self.0
    }
    pub fn empty() -> Self {
        Self(Sha256::digest([]).into())
    }
    pub fn leaf(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > MAX_OBJECT {
            return Err(Error("merkle_leaf_limit"));
        }
        let mut hash = Sha256::new();
        hash.update([0]);
        hash.update(bytes);
        Ok(Self(hash.finalize().into()))
    }
    pub(crate) fn parent(left: Self, right: Self) -> Self {
        let mut hash = Sha256::new();
        hash.update([1]);
        hash.update(left.0);
        hash.update(right.0);
        Self(hash.finalize().into())
    }
}
impl fmt::Display for MerkleHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("sha256:")?;
        for b in self.0 {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}
impl FromStr for MerkleHash {
    type Err = Error;
    fn from_str(text: &str) -> Result<Self, Error> {
        let hex = text
            .strip_prefix("sha256:")
            .ok_or(Error("unsupported_merkle_algorithm"))?;
        if hex.len() != 64
            || !hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(Error("invalid_merkle_hash"));
        }
        let mut bytes = [0; 32];
        for (slot, pair) in bytes.iter_mut().zip(hex.as_bytes().chunks_exact(2)) {
            let digit = |b: u8| if b <= b'9' { b - b'0' } else { b - b'a' + 10 };
            *slot = digit(pair[0]) * 16 + digit(pair[1]);
        }
        Ok(Self(bytes))
    }
}
/// Constructible only after inclusion verification; cannot be deserialized.
#[derive(Debug)]
pub struct InclusionChecked {
    root: MerkleHash,
    size: u64,
    index: u64,
    leaf: MerkleHash,
}
impl InclusionChecked {
    pub fn root(&self) -> MerkleHash {
        self.root
    }
    pub fn size(&self) -> u64 {
        self.size
    }
    pub fn index(&self) -> u64 {
        self.index
    }
    pub fn leaf(&self) -> MerkleHash {
        self.leaf
    }
}
pub fn verify_inclusion(
    leaf: MerkleHash,
    index: u64,
    size: u64,
    root: MerkleHash,
    path: &[MerkleHash],
) -> Result<InclusionChecked, Error> {
    if path.len() > 64 {
        return Err(Error("merkle_path_limit"));
    }
    if index >= size {
        return Err(Error("invalid_leaf_index"));
    }
    let (mut position, mut last) = (index, size - 1);
    let mut computed = leaf;
    for sibling in path {
        if last == 0 {
            return Err(Error("invalid_inclusion"));
        }
        if position & 1 == 1 || position == last {
            computed = MerkleHash::parent(*sibling, computed);
            while position != 0 && position & 1 == 0 {
                position >>= 1;
                last >>= 1;
            }
        } else {
            computed = MerkleHash::parent(computed, *sibling);
        }
        position >>= 1;
        last >>= 1;
    }
    if last != 0 || computed != root {
        return Err(Error("invalid_inclusion"));
    }
    Ok(InclusionChecked {
        root,
        size,
        index,
        leaf,
    })
}
/// An empty-prefix relation supplies no validation of the later nonempty tree root.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConsistencyScope {
    EmptyPrefix,
    EqualTree,
    Extension,
}
#[derive(Debug)]
pub struct ConsistencyChecked {
    first: MerkleHash,
    second: MerkleHash,
    first_size: u64,
    second_size: u64,
    scope: ConsistencyScope,
}
impl ConsistencyChecked {
    pub fn roots(&self) -> (MerkleHash, MerkleHash) {
        (self.first, self.second)
    }
    pub fn sizes(&self) -> (u64, u64) {
        (self.first_size, self.second_size)
    }
    pub fn scope(&self) -> ConsistencyScope {
        self.scope
    }
}
pub fn verify_consistency(
    first_size: u64,
    second_size: u64,
    first: MerkleHash,
    second: MerkleHash,
    path: &[MerkleHash],
) -> Result<ConsistencyChecked, Error> {
    if path.len() > 65 {
        return Err(Error("merkle_path_limit"));
    }
    if first_size > second_size {
        return Err(Error("invalid_tree_sizes"));
    }
    let checked = |scope| ConsistencyChecked {
        first,
        second,
        first_size,
        second_size,
        scope,
    };
    if first_size == 0 {
        if first != MerkleHash::empty()
            || !path.is_empty()
            || (second_size == 0 && second != MerkleHash::empty())
        {
            return Err(Error("invalid_consistency"));
        }
        return Ok(checked(ConsistencyScope::EmptyPrefix));
    }
    if first_size == second_size {
        return if first == second && path.is_empty() {
            Ok(checked(ConsistencyScope::EqualTree))
        } else {
            Err(Error("invalid_consistency"))
        };
    }
    if path.is_empty() {
        return Err(Error("invalid_consistency"));
    }
    let (mut position, mut last) = (first_size - 1, second_size - 1);
    while position & 1 == 1 {
        position >>= 1;
        last >>= 1;
    }
    let (start, remaining) = if first_size.is_power_of_two() {
        (first, path)
    } else {
        (path[0], &path[1..])
    };
    let (mut old, mut new) = (start, start);
    for sibling in remaining {
        if last == 0 {
            return Err(Error("invalid_consistency"));
        }
        if position & 1 == 1 || position == last {
            old = MerkleHash::parent(*sibling, old);
            new = MerkleHash::parent(*sibling, new);
            while position != 0 && position & 1 == 0 {
                position >>= 1;
                last >>= 1;
            }
        } else {
            new = MerkleHash::parent(new, *sibling);
        }
        position >>= 1;
        last >>= 1;
    }
    if old != first || new != second || last != 0 {
        return Err(Error("invalid_consistency"));
    }
    Ok(checked(ConsistencyScope::Extension))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn split(n: usize) -> usize {
        1 << (usize::BITS - 1 - (n - 1).leading_zeros())
    }
    fn root(leaves: &[MerkleHash]) -> MerkleHash {
        match leaves.len() {
            0 => MerkleHash::empty(),
            1 => leaves[0],
            n => {
                let k = split(n);
                MerkleHash::parent(root(&leaves[..k]), root(&leaves[k..]))
            }
        }
    }
    fn inclusion(leaves: &[MerkleHash], i: usize) -> Vec<MerkleHash> {
        if leaves.len() == 1 {
            return vec![];
        }
        let k = split(leaves.len());
        if i < k {
            let mut p = inclusion(&leaves[..k], i);
            p.push(root(&leaves[k..]));
            p
        } else {
            let mut p = inclusion(&leaves[k..], i - k);
            p.push(root(&leaves[..k]));
            p
        }
    }
    fn consistency(leaves: &[MerkleHash], old: usize, known: bool) -> Vec<MerkleHash> {
        if old == leaves.len() {
            return if known { vec![] } else { vec![root(leaves)] };
        }
        let k = split(leaves.len());
        if old <= k {
            let mut p = consistency(&leaves[..k], old, known);
            p.push(root(&leaves[k..]));
            p
        } else {
            let mut p = consistency(&leaves[k..], old - k, false);
            p.push(root(&leaves[..k]));
            p
        }
    }
    #[test]
    fn every_small_index_and_prefix_against_recursive_tree() {
        let leaves: Vec<_> = (0u64..65)
            .map(|i| MerkleHash::leaf(&i.to_be_bytes()).unwrap())
            .collect();
        let bad = MerkleHash::leaf(b"tampered").unwrap();
        for n in 1..=leaves.len() {
            let tree = &leaves[..n];
            let r = root(tree);
            for i in 0..n {
                let path = inclusion(tree, i);
                let checked = verify_inclusion(tree[i], i as u64, n as u64, r, &path).unwrap();
                assert_eq!(
                    (
                        checked.index(),
                        checked.size(),
                        checked.root(),
                        checked.leaf()
                    ),
                    (i as u64, n as u64, r, tree[i])
                );
                assert!(verify_inclusion(bad, i as u64, n as u64, r, &path).is_err());
                assert!(verify_inclusion(tree[i], i as u64, n as u64, bad, &path).is_err());
                let mut extra = path.clone();
                extra.push(bad);
                assert!(verify_inclusion(tree[i], i as u64, n as u64, r, &extra).is_err());
                for j in 0..path.len() {
                    let mut changed = path.clone();
                    changed[j] = bad;
                    assert!(verify_inclusion(tree[i], i as u64, n as u64, r, &changed).is_err());
                }
                if !path.is_empty() {
                    assert!(
                        verify_inclusion(tree[i], i as u64, n as u64, r, &path[..path.len() - 1])
                            .is_err()
                    );
                }
            }
            for old in 1..=n {
                let p = consistency(tree, old, true);
                let first = root(&tree[..old]);
                let checked = verify_consistency(old as u64, n as u64, first, r, &p).unwrap();
                assert_eq!(checked.roots(), (first, r));
                assert_eq!(checked.sizes(), (old as u64, n as u64));
                assert!(verify_consistency(old as u64, n as u64, bad, r, &p).is_err());
                assert!(verify_consistency(old as u64, n as u64, first, bad, &p).is_err());
                let mut extra = p.clone();
                extra.push(bad);
                assert!(verify_consistency(old as u64, n as u64, first, r, &extra).is_err());
                for j in 0..p.len() {
                    let mut changed = p.clone();
                    changed[j] = bad;
                    assert!(verify_consistency(old as u64, n as u64, first, r, &changed).is_err());
                }
                if !p.is_empty() {
                    assert!(
                        verify_consistency(old as u64, n as u64, first, r, &p[..p.len() - 1])
                            .is_err()
                    );
                }
            }
        }
    }
    #[test]
    fn empty_equal_malformed_and_integer_boundaries() {
        let empty = MerkleHash::empty();
        let h = MerkleHash::leaf(b"x").unwrap();
        assert_eq!(
            verify_consistency(0, 7, empty, h, &[]).unwrap().scope(),
            ConsistencyScope::EmptyPrefix
        );
        assert!(verify_consistency(0, 0, empty, h, &[]).is_err());
        assert!(verify_consistency(0, 7, h, h, &[]).is_err());
        assert!(verify_consistency(8, 7, h, h, &[]).is_err());
        assert_eq!(
            verify_consistency(u64::MAX, u64::MAX, h, h, &[])
                .unwrap()
                .scope(),
            ConsistencyScope::EqualTree
        );
        assert!(verify_inclusion(h, u64::MAX, u64::MAX, h, &[]).is_err());
        assert!(verify_inclusion(h, 0, 0, h, &[]).is_err());
        assert!(verify_inclusion(h, 0, 1, h, &[h; 65]).is_err());
        assert!(verify_consistency(1, u64::MAX, h, h, &[h; 66]).is_err());
        // Complete u64-depth path: no overflow at maximum tree size.
        let path = vec![h; 63];
        let mut r = h;
        for sibling in &path {
            r = MerkleHash::parent(*sibling, r);
        }
        assert!(verify_inclusion(h, (1u64 << 63) - 1, 1u64 << 63, r, &path).is_ok());
        assert!(MerkleHash::leaf(&vec![0; MAX_OBJECT + 1]).is_err());
        assert_eq!(h.to_string().parse::<MerkleHash>().unwrap(), h);
        for text in [
            "sha512:00",
            "sha256:00",
            "sha256:FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF",
        ] {
            assert!(text.parse::<MerkleHash>().is_err());
        }
    }
}
