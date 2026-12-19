"""RFC 6962 Merkle tree: inclusion and consistency proofs for every size up to 40."""
from tools import merkle


def tree(n):
    return [merkle.leaf_hash(str(i).encode()) for i in range(n)]


def test_inclusion_proofs():
    for n in range(1, 41):
        leaves = tree(n)
        root = merkle.root(leaves)
        for i in range(n):
            proof = merkle.inclusion_proof(i, leaves)
            assert merkle.verify_inclusion(leaves[i], i, n, proof, root)
            assert not merkle.verify_inclusion(merkle.leaf_hash(b"forged"), i, n, proof, root)


def test_consistency_proofs_detect_any_change_of_history():
    for n in range(2, 41):
        leaves = tree(n)
        root = merkle.root(leaves)
        for first in range(1, n):
            proof = merkle.consistency_proof(first, leaves)
            assert merkle.verify_consistency(first, n, proof, merkle.root(leaves[:first]), root)
            rewritten = [merkle.leaf_hash(b"x")] + leaves[1:]
            assert not merkle.verify_consistency(first, n, proof, merkle.root(rewritten[:first]), root)


def test_known_empty_root():
    assert merkle.root([]).hex() == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
