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
	"sort"
)

// Reference encoder for the string/array/record-only conformance profile.
// It is not an untrusted-input validator or a full RFC 8785 implementation.
func canonical(value any) string {
	switch v := value.(type) {
	case string:
		var b bytes.Buffer
		b.WriteByte('"')
		for _, c := range v {
			switch c {
			case '"', '\\':
				b.WriteByte('\\')
				b.WriteRune(c)
			case '\b':
				b.WriteString(`\b`)
			case '\t':
				b.WriteString(`\t`)
			case '\n':
				b.WriteString(`\n`)
			case '\f':
				b.WriteString(`\f`)
			case '\r':
				b.WriteString(`\r`)
			default:
				if c < 32 {
					fmt.Fprintf(&b, `\u%04x`, c)
				} else {
					b.WriteRune(c)
				}
			}
		}
		b.WriteByte('"')
		return b.String()
	case []any:
		var b bytes.Buffer
		b.WriteByte('[')
		for i, item := range v {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(canonical(item))
		}
		b.WriteByte(']')
		return b.String()
	case map[string]any:
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var b bytes.Buffer
		b.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(canonical(k))
			b.WriteByte(':')
			b.WriteString(canonical(v[k]))
		}
		b.WriteByte('}')
		return b.String()
	default:
		panic("unsupported conformance type")
	}
}

func main() {
	manifest, err := os.ReadFile("conformance/manifest.json")
	if err != nil {
		panic(err)
	}
	var value any
	if err = json.Unmarshal(manifest, &value); err != nil {
		panic(err)
	}
	if canonical(value) != string(manifest) {
		panic("canonical manifest mismatch")
	}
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
