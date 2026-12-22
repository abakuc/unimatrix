// Run from the repository root with go run conformance/feed_vectors.go.
// This checks the frozen two-leaf fixture only. A verified intent with
// placeholder policy and review IDs cannot authorise publication.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

type record struct {
	ID        string
	PublicKey string `json:"public_key_hex"`
	PAE       string `json:"pae_base64"`
	Envelope  struct {
		Payload, PayloadType string
		Signatures           []struct{ Sig string }
	}
}

func require(ok bool, what string) {
	if !ok {
		panic("feed vector mismatch: " + what)
	}
}

func read(path string) []byte {
	data, err := os.ReadFile("conformance/" + path)
	if err != nil {
		panic(err)
	}
	return data
}

func objectID(kind, payload string) string {
	frame := binary.BigEndian.AppendUint16([]byte("unimatrix\x00v1\x00"), uint16(len(kind)))
	frame = append(frame, kind...)
	frame = binary.BigEndian.AppendUint64(frame, uint64(len(payload)))
	return fmt.Sprintf("umx:1:%s:sha256:%x", kind, sha256.Sum256(append(frame, payload...)))
}

func pae(media, payload string) []byte {
	return []byte(fmt.Sprintf("DSSEv1 %d %s %d %s", len(media), media, len(payload), payload))
}

// Only the synthetic keys described in feed-vectors.md are trusted here.
func key(seed byte) ed25519.PublicKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, 32)).Public().(ed25519.PublicKey)
}

func matches(r record, media, payload string, signer ed25519.PublicKey) bool {
	e := r.Envelope
	if e.PayloadType != media || e.Payload != base64.StdEncoding.EncodeToString([]byte(payload)) || len(e.Signatures) != 1 {
		return false
	}
	signature := e.Signatures[0].Sig
	sig, err := base64.StdEncoding.Strict().DecodeString(signature)
	return err == nil && base64.StdEncoding.EncodeToString(sig) == signature &&
		ed25519.Verify(signer, pae(media, payload), sig)
}

func check(r record, kind, media, payload string, signer, other ed25519.PublicKey) {
	require(r.ID == objectID(kind, payload), kind+" identity")
	require(r.PublicKey == hex.EncodeToString(signer), kind+" pinned key")
	require(r.PAE == base64.StdEncoding.EncodeToString(pae(media, payload)), kind+" PAE")
	require(matches(r, media, payload, signer), kind+" envelope")
	require(!matches(r, media, payload, other), "wrong signer")

	// Change both the comparison input and the envelope to exercise the
	// signature check itself, beyond a simple string mismatch.
	bad := r
	bad.Envelope.Payload = base64.StdEncoding.EncodeToString([]byte(payload + "\n"))
	require(!matches(bad, media, payload+"\n", signer), "extra payload newline")
	bad = r
	bad.Envelope.PayloadType = "application/json"
	require(!matches(bad, "application/json", payload, signer), "type confusion")
	bad = r
	bad.Envelope.Signatures = nil
	require(!matches(bad, media, payload, signer), "missing signature")
	sig, err := base64.StdEncoding.DecodeString(r.Envelope.Signatures[0].Sig)
	require(err == nil && len(sig) == ed25519.SignatureSize, "signature encoding")
	sig[0] ^= 1
	bad.Envelope.Signatures = append(bad.Envelope.Signatures, r.Envelope.Signatures[0])
	bad.Envelope.Signatures[0].Sig = base64.StdEncoding.EncodeToString(sig)
	require(!matches(bad, media, payload, signer), "flipped signature")
	bad.Envelope.Signatures[0].Sig = "!"
	require(!matches(bad, media, payload, signer), "malformed base64")
}

type hash [sha256.Size]byte

func leaf(id string) hash { return sha256.Sum256(append([]byte{0}, id...)) }
func parent(left, right hash) hash {
	return sha256.Sum256(append(append([]byte{1}, left[:]...), right[:]...))
}
func digest(h hash) string { return fmt.Sprintf("sha256:%x", h) }

func paths(inclusion, consistency []string, old, target hash, entry string) bool {
	// For index one in a tree of size two the inclusion sibling is the
	// old root, and the consistency sibling is exactly the new leaf hash.
	right := leaf(entry)
	return len(inclusion) == 1 && inclusion[0] == digest(old) &&
		len(consistency) == 1 && consistency[0] == digest(right) &&
		parent(old, right) == target
}

func main() {
	var v struct {
		Leaves                      []string
		Intent, First, Second, Fork record
		Inclusion                   []string `json:"inclusion_index_1_size_2"`
		Consistency                 []string `json:"consistency_1_to_2"`
	}
	if err := json.Unmarshal(read("feed-vectors.json"), &v); err != nil {
		panic(err)
	}
	a := strings.TrimSpace(string(read("retrieval.expected")))
	b := objectID("package", "fixture-B")
	require(len(v.Leaves) == 2 && v.Leaves[0] == a && v.Leaves[1] == b, "package IDs")

	publisher, operator := key(67), key(72)
	const intentType = "application/vnd.unimatrix.publication-intent.v1+json"
	intent := fmt.Sprintf(`{"expires_at":100,"not_before":10,"package":%q,"policy":%q,"registry":%q,"review":%q,"rights":"redistribution_permitted","schema":"unimatrix.publication-intent.v1"}`,
		a, objectID("policy", "policy"), "registry:"+strings.Repeat("a", 64), objectID("evidence", "review"))
	check(v.Intent, "evidence", intentType, intent, publisher, operator)
	for _, binding := range []string{a, objectID("policy", "policy"), "registry:" + strings.Repeat("a", 64), objectID("evidence", "review")} {
		require(!matches(v.Intent, intentType, strings.Replace(intent, binding, b, 1), publisher), "wrong intent binding")
	}

	const checkpointType = "application/vnd.unimatrix.checkpoint.v1+json"
	logID := "log:" + strings.Repeat("1", 64)
	checkpoint := func(r record, size int, root hash) {
		body := fmt.Sprintf(`{"log":%q,"root":%q,"schema":"unimatrix.checkpoint.v1","size":%d}`, logID, digest(root), size)
		check(r, "checkpoint", checkpointType, body, operator, publisher)
		wrongLog := strings.Replace(body, logID, "log:"+strings.Repeat("2", 64), 1)
		require(!matches(r, checkpointType, wrongLog, operator), "wrong log")
	}
	old, fork := leaf(a), leaf(b)
	target := parent(old, fork)
	checkpoint(v.First, 1, old)
	checkpoint(v.Second, 2, target)
	checkpoint(v.Fork, 1, fork)
	require(old != fork && v.First.ID != v.Fork.ID, "expected signed conflict")
	require(paths(v.Inclusion, v.Consistency, old, target, b), "two-leaf proofs")
	require(!paths(v.Consistency, v.Inclusion, old, target, b), "swapped paths")
	require(!paths(v.Inclusion, v.Consistency, old, target, b+"\n"), "changed leaf")
	require(!paths(v.Inclusion, v.Consistency, fork, target, b), "conflicting anchor")
	fmt.Println("Go feed vectors checked: intent, three checkpoints, two paths and negative controls")
}
