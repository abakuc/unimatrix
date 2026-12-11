// Independent standard-library implementation of the published framing vectors.
// This checks interoperability, not mathematical proof validity.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
)

func main() {
	input, err := os.ReadFile("conformance/identity.json")
	if err != nil {
		panic(err)
	}
	var vectors []struct{ Kind, Payload, ID string }
	if err = json.Unmarshal(input, &vectors); err != nil {
		panic(err)
	}
	for _, v := range vectors {
		var framed bytes.Buffer
		framed.WriteString("unimatrix\x00v1\x00")
		if err = binary.Write(&framed, binary.BigEndian, uint16(len(v.Kind))); err != nil {
			panic(err)
		}
		framed.WriteString(v.Kind)
		if err = binary.Write(&framed, binary.BigEndian, uint64(len([]byte(v.Payload)))); err != nil {
			panic(err)
		}
		framed.WriteString(v.Payload)
		digest := sha256.Sum256(framed.Bytes())
		actual := "umx:1:" + v.Kind + ":sha256:" + hex.EncodeToString(digest[:])
		if actual != v.ID {
			panic("identity conformance mismatch")
		}
	}
	fmt.Printf("Checked %d identity vectors using Go standard library\n", len(vectors))
}
