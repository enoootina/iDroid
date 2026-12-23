// SPDX-License-Identifier: GPL-3.0-or-later

package main

import "testing"

func TestAccountEndpointOwner(t *testing.T) {
	const label = "com.apple.akd"
	job := func(name string, services ...string) map[string]any {
		ms := map[string]any{}
		for _, service := range services {
			ms[service] = true
		}
		return map[string]any{"Label": name, "Program": "/fixture/" + name, "MachServices": ms}
	}
	stock := map[string]any{label: job(label, "owned", "free")}
	for _, scenario := range []string{"partial", "missing", "relocated"} {
		t.Run(scenario, func(t *testing.T) {
			owner := job("other", "owned")
			live := map[string]any{"other": owner}
			switch scenario {
			case "partial":
				live[label] = job(label, "local")
			case "relocated":
				live["elsewhere"] = job(label, "local")
			}
			changed := repairAccountJobs(live, stock)
			if scenario == "partial" {
				ms := live[label].(map[string]any)["MachServices"].(map[string]any)
				if !changed || len(ms) != 2 || ms["local"] != true || ms["free"] != true {
					t.Errorf("expected only the free endpoint to be restored, got %v", ms)
				}
			} else if changed || live[label] != nil {
				t.Error("restored a conflicting or relocated job")
			}
			if owner["MachServices"].(map[string]any)["owned"] != true || repairAccountJobs(live, stock) {
				t.Error("changed existing owner or repeated a repair")
			}
		})
	}
}
