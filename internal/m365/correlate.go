package m365

import (
	"sort"
	"strings"

	"github.com/jusso-dev/numbat/internal/store"
	"github.com/jusso-dev/numbat/pkg/protocol"
)

// IntuneAgentCorrelation reconciles Microsoft Intune managed device records against live numbat-agent telemetry.
type IntuneAgentCorrelation struct {
	DeviceName        string `json:"device_name"`
	OS                string `json:"os"`
	IntuneDeviceID    string `json:"intune_device_id,omitempty"`
	NumbatDeviceID    string `json:"numbat_device_id,omitempty"`
	IntuneCompliance  string `json:"intune_compliance"`
	IntuneEncrypted   *bool  `json:"intune_encrypted,omitempty"`
	AgentEncrypted    *bool  `json:"agent_encrypted,omitempty"`
	CorrelationStatus string `json:"correlation_status"` // aligned, encryption_drift, intune_behind, missing_agent, no_agent_available, unmanaged_in_intune
	RecommendedAction string `json:"recommended_action"`
}

// agentRunsOn leaves out phones and tablets.
func agentRunsOn(os string) bool {
	os = strings.ToLower(os)
	return strings.Contains(os, "windows") || strings.Contains(os, "mac") || strings.Contains(os, "linux")
}

// CorrelateIntuneWithAgents compares Intune managed devices against enrolled numbat-agent endpoints
// to surface coverage gaps and encryption/compliance telemetry drift.
func CorrelateIntuneWithAgents(snap *Snapshot, devices []store.Device) []IntuneAgentCorrelation {
	byIntuneID := map[string]store.Device{}
	byHost := map[string]store.Device{}
	matchedNumbatIDs := map[string]bool{}

	for _, d := range devices {
		if d.IntuneDeviceID != "" {
			byIntuneID[strings.ToLower(d.IntuneDeviceID)] = d
		}
		if d.Hostname != "" {
			byHost[strings.ToLower(d.Hostname)] = d
		}
	}

	out := make([]IntuneAgentCorrelation, 0)
	if !snap.Covers(AreaIntune) {
		return out // without Intune data, every endpoint would look unmanaged
	}

	{
		for _, idDev := range snap.Intune.Devices {
			encIntune := idDev.IsEncrypted
			agentDev, found := byIntuneID[strings.ToLower(idDev.ID)]
			if !found {
				agentDev, found = byHost[strings.ToLower(idDev.DeviceName)]
			}

			if !found && !agentRunsOn(idDev.OS) {
				out = append(out, IntuneAgentCorrelation{
					DeviceName: idDev.DeviceName, OS: idDev.OS, IntuneDeviceID: idDev.ID, IntuneCompliance: idDev.ComplianceState, IntuneEncrypted: &encIntune,
					CorrelationStatus: "no_agent_available",
					RecommendedAction: "The Numbat agent does not run on this kind of device. Intune looks after it.",
				})
				continue
			}
			if !found {
				out = append(out, IntuneAgentCorrelation{
					DeviceName:        idDev.DeviceName,
					OS:                idDev.OS,
					IntuneDeviceID:    idDev.ID,
					IntuneCompliance:  idDev.ComplianceState,
					IntuneEncrypted:   &encIntune,
					CorrelationStatus: "missing_agent",
					RecommendedAction: "Install the Numbat agent, so its vulnerabilities can be found.",
				})
				continue
			}

			matchedNumbatIDs[agentDev.ID] = true
			encAgent := agentDev.SecurityPosture.DiskEncrypted
			status := "aligned"
			action := "Intune and the agent agree."
			switch known := agentDev.Knows(protocol.SectionEncryption); {
			case known && encIntune && !encAgent:
				status = "encryption_drift"
				action = "Intune says it is encrypted, but the agent on it says it is not. Sync the device in Intune, then check BitLocker or FileVault on it."
			case known && !encIntune && encAgent:
				status = "intune_behind"
				action = "It is encrypted, but Intune does not know that yet. Sync the device in Intune."
			case idDev.BreaksRules():
				action = "It does not meet your Intune rules. Its page in Intune says which one it breaks."
			}

			out = append(out, IntuneAgentCorrelation{
				DeviceName:        idDev.DeviceName,
				OS:                agentDev.OSName,
				IntuneDeviceID:    idDev.ID,
				NumbatDeviceID:    agentDev.ID,
				IntuneCompliance:  idDev.ComplianceState,
				IntuneEncrypted:   &encIntune,
				AgentEncrypted:    &encAgent,
				CorrelationStatus: status,
				RecommendedAction: action,
			})
		}
	}

	for _, d := range devices {
		if matchedNumbatIDs[d.ID] {
			continue
		}
		encAgent := d.SecurityPosture.DiskEncrypted
		out = append(out, IntuneAgentCorrelation{
			DeviceName:        d.Hostname,
			OS:                d.OSName,
			NumbatDeviceID:    d.ID,
			IntuneCompliance:  "not_in_intune",
			AgentEncrypted:    &encAgent,
			CorrelationStatus: "unmanaged_in_intune",
			RecommendedAction: "It is not in Intune. That is normal for a server. Enrol it if it belongs to a person.",
		})
	}

	sort.Slice(out, func(i, j int) bool {
		return out[i].DeviceName < out[j].DeviceName
	})
	return out
}
