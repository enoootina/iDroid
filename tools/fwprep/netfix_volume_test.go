// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"encoding/hex"
	"strings"
	"testing"
)

// The first byte is the low byte of the fsid in the phone's kMounts.
// Compare decoded bytes, including the zero padding returned by getattrlist.
func TestNetFixVolumeRegistry(t *testing.T) {
	mounted := map[string]byte{"System": 1, "Data": 2, "Preboot": 3}
	seen := map[[16]byte]bool{}
	tree := &dtNode{props: []dtProp{{name: "model", value: []byte("iPhone14,7\x00")}}}
	var visit func(*regNode)
	visit = func(n *regNode) {
		if n.class == "AppleAPFSVolume" {
			value, _ := n.props.get("UUID")
			s := string(value.(vStr))
			if len(s) != 36 || s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-' {
				t.Fatalf("invalid volume UUID format on %s", n.name)
			}
			raw, err := hex.DecodeString(strings.ReplaceAll(s, "-", ""))
			if err != nil || len(raw) != 16 {
				t.Fatalf("invalid volume UUID bytes on %s", n.name)
			}
			var id [16]byte
			copy(id[:], raw)
			if id == [16]byte{} || seen[id] {
				t.Fatalf("zero or duplicate volume UUID on %s", n.name)
			}
			seen[id] = true
			if first, ok := mounted[n.name]; ok {
				if id != [16]byte{first} {
					t.Errorf("registry differs from volume attributes for %s", n.name)
				}
				delete(mounted, n.name)
			}
		}
		for _, child := range n.children {
			visit(child)
		}
	}
	visit(buildRegistry(tree, false))
	if len(seen) != 7 || len(mounted) != 0 {
		t.Errorf("incomplete volume inventory, %d distinct, %d mounted missing", len(seen), len(mounted))
	}
}
