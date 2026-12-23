// SPDX-License-Identifier: GPL-3.0-or-later

package main

import "testing"

func TestAccountNetworkJobRepair(t *testing.T) {
	for _, label := range []string{"com.apple.trustd", "com.apple.nsurlsessiond"} {
		t.Run(label, func(t *testing.T) {
			key := "/System/Library/LaunchDaemons/" + label + ".plist"
			job := func() map[string]any {
				return map[string]any{
					"Label": label, "Program": "/fixture/daemon",
					"MachServices": map[string]any{"existing": true, "missing": true},
				}
			}
			stock := map[string]any{key: job()}
			live := map[string]any{}
			if !repairAccountJobs(live, stock) || live[key] == nil {
				t.Error("missing stock job was not restored")
			}
			cur := job()
			live[key] = cur
			endpoints := map[string]any{"existing": false}
			cur["MachServices"] = endpoints
			cur["Disabled"] = true
			if repairAccountJobs(live, stock) || len(endpoints) != 1 {
				t.Fatal("modified disabled job")
			}
			delete(cur, "Disabled")
			if !repairAccountJobs(live, stock) || endpoints["missing"] != true || endpoints["existing"] != false {
				t.Error("expected only the absent stock endpoint to be restored")
			}
			if repairAccountJobs(live, stock) {
				t.Fatal("second repair should be a no-op")
			}
		})
	}
}
