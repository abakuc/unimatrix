// Independent DSSE signature verification using Go's standard Ed25519 implementation.
package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
)

func main() {
	if len(os.Args) != 3 {
		panic("expected envelope and public key")
	}
	encoded, err := os.ReadFile(os.Args[1])
	if err != nil {
		panic(err)
	}
	key, err := os.ReadFile(os.Args[2])
	if err != nil || len(key) != ed25519.PublicKeySize {
		panic("invalid public key")
	}
	var envelope struct {
		Payload     string `json:"payload"`
		PayloadType string `json:"payloadType"`
		Signatures  []struct {
			Sig string `json:"sig"`
		} `json:"signatures"`
	}
	if json.Unmarshal(encoded, &envelope) != nil || envelope.PayloadType != "application/vnd.unimatrix.native-lean-replay.v1+json" {
		panic("invalid envelope")
	}
	payload, err := base64.StdEncoding.DecodeString(envelope.Payload)
	if err != nil {
		panic(err)
	}
	message := append([]byte(fmt.Sprintf("DSSEv1 %d %s %d ", len(envelope.PayloadType), envelope.PayloadType, len(payload))), payload...)
	for _, entry := range envelope.Signatures {
		sig, err := base64.StdEncoding.DecodeString(entry.Sig)
		if err == nil && ed25519.Verify(ed25519.PublicKey(key), message, sig) {
			fmt.Println("independent Go signature conformance passed; no mathematical claim")
			return
		}
	}
	panic("signature verification failed")
}
