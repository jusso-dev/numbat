package attackpath

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/jusso-dev/numbat/internal/cloud"
)

// discoverCloudPaths turns failing settings from connected cloud services (Azure, Azure DevOps,
// Jira and Confluence) into attack paths with proved remediations. Findings marked not assessed,
// pass, or not applicable never produce a path.
func discoverCloudPaths(in Input) []DiscoveredPath {
	var paths []DiscoveredPath

	if svc, failed := failingCloudFindings(in.Cloud, cloud.Azure); len(failed) > 0 {
		paths = append(paths, discoverAzurePaths(svc, failed)...)
	}
	if svc, failed := failingCloudFindings(in.Cloud, cloud.DevOps); len(failed) > 0 {
		paths = append(paths, discoverDevOpsPaths(svc, failed)...)
	}
	if svc, failed := failingCloudFindings(in.Cloud, cloud.Atlassian); len(failed) > 0 {
		if p, ok := discoverAtlassianPath(svc, failed); ok {
			paths = append(paths, p)
		}
	}

	return paths
}

func failingCloudFindings(services []cloud.Service, serviceID string) (cloud.Service, map[string]cloud.Finding) {
	for _, svc := range services {
		if !svc.Connected || svc.Snapshot == nil {
			continue
		}
		if firstNonEmpty(svc.ID, svc.Snapshot.Service) != serviceID {
			continue
		}
		out := map[string]cloud.Finding{}
		for _, f := range svc.Snapshot.Findings {
			if f.Status == cloud.Fail && f.ID != "" {
				if _, exists := out[f.ID]; !exists {
					out[f.ID] = f
				}
			}
		}
		return svc, out
	}
	return cloud.Service{}, nil
}

func cloudRiskSeverity(score int) string {
	switch {
	case score >= 85:
		return "critical"
	case score >= 65:
		return "high"
	default:
		return "medium"
	}
}

func cloudSentence(s string) string {
	s = strings.TrimSpace(s)
	s = strings.TrimRight(s, ".")
	if s == "" {
		return ""
	}
	return s + "."
}

func cloudLikelihood(base string, svc cloud.Service) string {
	text := cloudSentence(base)
	if svc.Problem != "" {
		text += " This is from the last successful reading, before a later check failed."
	}
	return text
}

func cloudTarget(svc cloud.Service, fallback string) string {
	if svc.Snapshot == nil {
		return fallback
	}
	if t := strings.TrimSpace(svc.Snapshot.Target); t != "" {
		return t
	}
	if len(svc.Snapshot.Scope) > 0 {
		return andList(firstN(svc.Snapshot.Scope, 2))
	}
	return fallback
}

func cloudNames(f cloud.Finding, limit int, one, many string) string {
	if names := strings.TrimRight(strings.TrimSpace(f.Names(limit)), "."); names != "" {
		return names
	}
	if f.WrongTotal > 0 {
		return countOf(f.WrongTotal, one, many)
	}
	return "the affected resources"
}

func cloudAffectedHosts(svc cloud.Service, findings []cloud.Finding, fallback string) []string {
	var items []string
	for _, f := range findings {
		for _, r := range firstNResources(f.Wrong, 3) {
			if name := strings.TrimSpace(r.Name); name != "" {
				items = append(items, name)
			}
		}
	}
	items = append(items, cloudTarget(svc, fallback))
	return uniqueStrings(items)
}

func firstNResources(in []cloud.Resource, n int) []cloud.Resource {
	if len(in) <= n {
		return in
	}
	return in[:n]
}

func cloudAction(serviceID string, f cloud.Finding, title, kind, e8 string) RemediationAction {
	return RemediationAction{
		ID:            "cloud-" + slug(f.ID),
		Title:         strings.TrimRight(strings.TrimSpace(title), "."),
		Kind:          kind,
		AutoHealReady: false,
		E8Control:     e8,
		Summary:       cloudSentence(f.Fix),
		change:        cloudFixed(serviceID, f.ID),
	}
}

func cloudCount(f cloud.Finding) int {
	return maxInt(f.WrongTotal, len(f.Wrong))
}

func agree(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

func cloudGapPhrase(problem string) string {
	s := strings.TrimRight(strings.TrimSpace(problem), ".")
	if s == "" {
		return ""
	}
	for _, proper := range []string{"Azure DevOps", "Azure", "Jira", "Confluence"} {
		if strings.HasPrefix(s, proper) {
			if len(s) == len(proper) {
				return s
			}
			next, _ := utf8.DecodeRuneInString(s[len(proper):])
			if !unicode.IsLetter(next) {
				return s
			}
		}
	}
	r, size := utf8.DecodeRuneInString(s)
	return string(unicode.ToLower(r)) + s[size:]
}

func discoverAzurePaths(svc cloud.Service, failed map[string]cloud.Finding) []DiscoveredPath {
	var paths []DiscoveredPath
	target := cloudTarget(svc, "Azure")

	if f, ok := failed["AZ-NETWORK-REMOTE"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "network security group", "network security groups")
		score := 88
		sev := cloudRiskSeverity(score)
		title := "Azure lets the internet reach Remote Desktop or SSH"
		entryID := "entry:cloud:azure-net-remote"
		vulnID := "vuln:cloud:az-network-remote"
		crownID := "crown:cloud:azure-vms"
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-NET-REMOTE",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "internet",
			CrownJewel:      "Virtual machines in Azure",
			Likelihood:      cloudLikelihood(fmt.Sprintf("Inbound rules on %s allow Remote Desktop or SSH from the internet.", names), svc),
			BusinessRisk:    "Outsiders scan these ports to guess passwords and take over virtual machines.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Reconnaissance", "Initial Access", "Credential Access"},
			MITRETechniques: []string{"T1595", "T1133", "T1110"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "The internet", Sublabel: target, Severity: sev},
				{ID: vulnID, Type: NodeNetwork, Label: "Open Remote Desktop or SSH rule", Sublabel: cloudNames(f, 2, "group", "groups"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Virtual machines in Azure", Sublabel: target, Severity: "critical"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1595", Label: "Find exposed remote access port", Evidence: f.Found, Exploitability: 0.94},
				{From: vulnID, To: crownID, TechniqueID: "T1110", Label: "Try stolen or guessed passwords", Evidence: fmt.Sprintf("Exposed rules in %s", names), Exploitability: 0.89},
			},
			Steps: []string{
				fmt.Sprintf("Inbound rules on %s allow the internet to reach Remote Desktop or SSH.", names),
				"An outsider scans those ports and tries stolen or guessed passwords against virtual machines behind them.",
				"Once signed in, they can take over the virtual machine and reach other resources on its network.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Remove internet access to Remote Desktop and SSH in Azure", "perimeter_firewall", "ISM-1416"),
			},
			DefenderKQL: "AzureDiagnostics\n| where TimeGenerated > ago(7d)\n| where ResourceType =~ \"NETWORKSECURITYGROUPS\" and Category =~ \"NetworkSecurityGroupRuleCounter\"\n| where tostring(column_ifexists(\"type_s\", \"\")) =~ \"allow\" and tostring(column_ifexists(\"direction_s\", \"\")) =~ \"Inbound\"\n| extend Rule = tostring(column_ifexists(\"ruleName_s\", \"\")), Port = tostring(column_ifexists(\"destinationPortRange_s\", \"\")), Source = tostring(column_ifexists(\"sourceAddressPrefix_s\", \"\"))\n| where Port in (\"22\", \"3389\", \"*\") or Rule has_any (\"rdp\", \"ssh\")\n| summarize Hits=count() by Rule, Port, Source",
		})
	}

	if f, ok := failed["AZ-NETWORK-DATABASE"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "network security group", "network security groups")
		score := 86
		sev := cloudRiskSeverity(score)
		title := "Azure lets the internet reach databases or file shares"
		entryID := "entry:cloud:azure-net-db"
		vulnID := "vuln:cloud:az-network-database"
		crownID := "crown:cloud:azure-data"
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-NET-DB",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "internet",
			CrownJewel:      "Databases and file shares in Azure",
			Likelihood:      cloudLikelihood(fmt.Sprintf("Inbound rules on %s expose database or file share ports to the internet.", names), svc),
			BusinessRisk:    "Strangers can reach private databases directly to read, change or delete records.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Reconnaissance", "Initial Access", "Collection"},
			MITRETechniques: []string{"T1595", "T1190", "T1530"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "The internet", Sublabel: target, Severity: sev},
				{ID: vulnID, Type: NodeNetwork, Label: "Open database or file share rule", Sublabel: cloudNames(f, 2, "group", "groups"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Databases and file shares in Azure", Sublabel: target, Severity: "critical"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1595", Label: "Find exposed database or file share port", Evidence: f.Found, Exploitability: 0.93},
				{From: vulnID, To: crownID, TechniqueID: "T1190", Label: "Connect directly to data services", Evidence: fmt.Sprintf("Exposed rules in %s", names), Exploitability: 0.88},
			},
			Steps: []string{
				fmt.Sprintf("Inbound rules on %s let the internet reach database or file share ports.", names),
				"An outsider discovers the open service and attempts weak passwords or known flaws against it.",
				"If they get through, they can read, change or delete stored data directly.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Remove internet access to databases and file shares in Azure", "perimeter_firewall", "ISM-1416"),
			},
			DefenderKQL: "AzureDiagnostics\n| where TimeGenerated > ago(7d)\n| where ResourceType =~ \"NETWORKSECURITYGROUPS\" and Category =~ \"NetworkSecurityGroupRuleCounter\"\n| where tostring(column_ifexists(\"type_s\", \"\")) =~ \"allow\" and tostring(column_ifexists(\"direction_s\", \"\")) =~ \"Inbound\"\n| extend Rule = tostring(column_ifexists(\"ruleName_s\", \"\")), Port = tostring(column_ifexists(\"destinationPortRange_s\", \"\")), Source = tostring(column_ifexists(\"sourceAddressPrefix_s\", \"\"))\n| where Port in (\"445\", \"1433\", \"1521\", \"3306\", \"5432\", \"6379\", \"9200\", \"27017\", \"*\")\n| summarize Hits=count() by Rule, Port, Source",
		})
	}

	if f, ok := failed["AZ-STORAGE-PUBLIC"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "storage account", "storage accounts")
		score := 78
		sev := cloudRiskSeverity(score)
		title := agree(n, "An Azure storage account allows anonymous blob access", "Azure storage accounts allow anonymous blob access")
		entryID := "entry:cloud:azure-storage-public"
		vulnID := "vuln:cloud:az-storage-public"
		crownID := "crown:cloud:azure-blobs"
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-STORAGE-PUBLIC",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "internet",
			CrownJewel:      "Files in Azure storage accounts",
			Likelihood:      cloudLikelihood(fmt.Sprintf("Anonymous blob access is allowed on %s at the account level.", names), svc),
			BusinessRisk:    "If a container is marked public now or later, anyone on the internet can download its files without signing in.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Reconnaissance", "Collection"},
			MITRETechniques: []string{"T1595", "T1530"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "The internet", Sublabel: "No sign-in required", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Anonymous blob access enabled", Sublabel: cloudNames(f, 2, "account", "accounts"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Files in Azure storage accounts", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1595", Label: "Find public storage containers", Evidence: f.Found, Exploitability: 0.85},
				{From: vulnID, To: crownID, TechniqueID: "T1530", Label: "Download blobs without signing in", Evidence: fmt.Sprintf("Anonymous access allowed on %s", names), Exploitability: 0.82},
			},
			Steps: []string{
				fmt.Sprintf("Anonymous blob access is turned on for %s.", names),
				"Anyone on the internet can probe for public container names on those accounts.",
				"Files in any public container can be downloaded without an account or audit sign-in.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Turn off anonymous blob access on Azure storage accounts", "cloud_config", "ISM-1420"),
			},
			DefenderKQL: "AzureDiagnostics\n| where TimeGenerated > ago(7d)\n| where ResourceType =~ \"STORAGEACCOUNTS\"\n| where tostring(column_ifexists(\"authenticationType_s\", \"\")) =~ \"Anonymous\"\n| extend Account = tostring(column_ifexists(\"accountName_s\", \"\")), Caller = tostring(column_ifexists(\"callerIpAddress_s\", \"\")), Operation = tostring(column_ifexists(\"operationName_s\", \"\"))\n| summarize Requests=count(), Callers=dcount(Caller) by Account, Operation",
		})
	}

	if f, ok := failed["AZ-REGISTRY-ANONYMOUS"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "container registry", "container registries")
		score := 80
		sev := cloudRiskSeverity(score)
		title := agree(n, "An Azure container registry allows anonymous image downloads", "Azure container registries allow anonymous image downloads")
		entryID := "entry:cloud:azure-acr-public"
		vulnID := "vuln:cloud:az-registry-anonymous"
		crownID := "crown:cloud:azure-images"
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-ACR-PUBLIC",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "internet",
			CrownJewel:      "Container images and secrets in Azure",
			Likelihood:      cloudLikelihood(fmt.Sprintf("Anonymous image pull is turned on for %s, letting anyone on the internet download images without signing in.", names), svc),
			BusinessRisk:    "Outsiders can download your application code, configuration and any passwords or keys baked into image layers.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Reconnaissance", "Collection", "Credential Access"},
			MITRETechniques: []string{"T1595", "T1530", "T1552"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "The internet", Sublabel: "No sign-in required", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Anonymous pull enabled", Sublabel: cloudNames(f, 2, "registry", "registries"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Container images and secrets in Azure", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1595", Label: "Find public container registry", Evidence: f.Found, Exploitability: 0.87},
				{From: vulnID, To: crownID, TechniqueID: "T1530", Label: "Pull images and inspect layers for secrets", Evidence: fmt.Sprintf("Anonymous pull enabled on %s", names), Exploitability: 0.84},
			},
			Steps: []string{
				fmt.Sprintf("Anonymous pull is turned on for %s.", names),
				"Anyone on the internet can download container images from those registries without signing in.",
				"They can read internal source code and search image layers for stored credentials or keys.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Turn off anonymous image pull on Azure container registries", "cloud_config", "ISM-1508"),
			},
			DefenderKQL: "AzureDiagnostics\n| where TimeGenerated > ago(7d)\n| where ResourceType =~ \"REGISTRIES\"\n| where Category in~ (\"ContainerRegistryRepositoryEvents\", \"ContainerRegistryLoginEvents\")\n| extend Registry = tostring(column_ifexists(\"registry_s\", \"\")), Repository = tostring(column_ifexists(\"repository_s\", \"\")), Action = tostring(column_ifexists(\"operationName_s\", \"\")), Caller = tostring(column_ifexists(\"callerIPAddress_s\", \"\"))\n| summarize Pulls=count(), Callers=dcount(Caller) by Registry, Repository, Action",
		})
	}

	if f, ok := failed["AZ-NETWORK-NO-NSG"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "network interface", "network interfaces")
		score := 88
		sev := cloudRiskSeverity(score)
		title := agree(n, "An Azure public network interface has no security group", "Azure public network interfaces have no security group")
		entryID := "entry:cloud:azure-no-nsg"
		vulnID := "vuln:cloud:az-network-no-nsg"
		crownID := "crown:cloud:azure-no-nsg-vms"
		nicStep := "One or more public network interfaces have no network security group on the interface or subnet."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			nicStep = fmt.Sprintf("%s %s a public IP with no network security group on the interface or subnet.", names, agree(n, "has", "have"))
		case f.WrongTotal > 0:
			nicStep = fmt.Sprintf("%s in Azure %s a public IP with no network security group.", names, agree(n, "has", "have"))
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-NO-NSG",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "internet",
			CrownJewel:      "Virtual machines in Azure",
			Likelihood:      cloudLikelihood(fmt.Sprintf("%s %s exposed directly to the internet without a network security group.", names, agree(n, "is", "are")), svc),
			BusinessRisk:    "Every listening port on the machine is reachable from the internet without firewall filtering.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Reconnaissance", "Initial Access"},
			MITRETechniques: []string{"T1595", "T1190"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "The internet", Sublabel: target, Severity: sev},
				{ID: vulnID, Type: NodeNetwork, Label: "No network security group", Sublabel: cloudNames(f, 2, "interface", "interfaces"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Virtual machines in Azure", Sublabel: target, Severity: "critical"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1595", Label: "Scan public interface directly", Evidence: f.Found, Exploitability: 0.94},
				{From: vulnID, To: crownID, TechniqueID: "T1190", Label: "Exploit unfiltered listening service", Evidence: fmt.Sprintf("No NSG on %s", names), Exploitability: 0.89},
			},
			Steps: []string{
				nicStep,
				"An outsider scans every port on the public IP address without any network security group rules blocking them.",
				"They target any exposed service or weak password to take over the virtual machine.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Attach a network security group to public Azure network interfaces", "perimeter_firewall", "ISM-1416"),
			},
			DefenderKQL: "AzureDiagnostics\n| where TimeGenerated > ago(7d)\n| where ResourceType =~ \"NETWORKINTERFACES\"\n| extend NIC = tostring(column_ifexists(\"Resource\", \"\")), Action = tostring(column_ifexists(\"OperationName\", \"\")), Caller = tostring(column_ifexists(\"callerIpAddress_s\", \"\"))\n| summarize Events=count(), Callers=dcount(Caller) by NIC, Action",
		})
	}

	if f, ok := failed["AZ-AKS-API-ACCESS"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "AKS cluster", "AKS clusters")
		score := 80
		sev := cloudRiskSeverity(score)
		title := agree(n, "An Azure AKS API server is open to the internet", "Azure AKS API servers are open to the internet")
		entryID := "entry:cloud:azure-aks-api"
		vulnID := "vuln:cloud:az-aks-api-access"
		crownID := "crown:cloud:azure-aks-clusters"
		aksStep := "One or more AKS clusters expose their Kubernetes API server to the internet without address restrictions."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			aksStep = fmt.Sprintf("The Kubernetes API server on %s is open to the internet without address restrictions.", names)
		case f.WrongTotal > 0:
			aksStep = fmt.Sprintf("%s in Azure %s a Kubernetes API server open to the internet.", names, agree(n, "exposes", "expose"))
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-AKS-API",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "internet",
			CrownJewel:      "Kubernetes clusters in Azure",
			Likelihood:      cloudLikelihood(fmt.Sprintf("The Kubernetes API server on %s can be reached from any internet address.", names), svc),
			BusinessRisk:    "Outsiders can probe Kubernetes authentication directly and exploit leaked credentials or cluster vulnerabilities.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Reconnaissance", "Initial Access"},
			MITRETechniques: []string{"T1595", "T1190"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "The internet", Sublabel: "Unrestricted API server", Severity: sev},
				{ID: vulnID, Type: NodeNetwork, Label: "Public AKS API server", Sublabel: cloudNames(f, 2, "cluster", "clusters"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Kubernetes clusters in Azure", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1595", Label: "Reach public Kubernetes API endpoint", Evidence: f.Found, Exploitability: 0.85},
				{From: vulnID, To: crownID, TechniqueID: "T1190", Label: "Probe cluster API and credentials", Evidence: fmt.Sprintf("Unrestricted API server on %s", names), Exploitability: 0.80},
			},
			Steps: []string{
				aksStep,
				"Anyone on the internet can contact the Kubernetes API server directly.",
				"A leaked kubeconfig, misconfigured role or API server flaw grants access to workloads and secrets inside the cluster.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Restrict Azure AKS API server access to private or trusted networks", "perimeter_firewall", "ISM-1416"),
			},
			DefenderKQL: "AzureDiagnostics\n| where TimeGenerated > ago(7d)\n| where ResourceType =~ \"MANAGEDCLUSTERS\" and Category =~ \"kube-apiserver\"\n| extend Caller = tostring(column_ifexists(\"sourceIPs_s\", \"\")), Log = tostring(column_ifexists(\"log_s\", \"\"))\n| summarize Calls=count() by Caller",
		})
	}

	if f, ok := failed["AZ-SQLMI-NETWORK"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "SQL Managed Instance", "SQL Managed Instances")
		score := 86
		sev := cloudRiskSeverity(score)
		title := agree(n, "An Azure SQL Managed Instance allows public connections", "Azure SQL Managed Instances allow public connections")
		entryID := "entry:cloud:azure-sqlmi-public"
		vulnID := "vuln:cloud:az-sqlmi-network"
		crownID := "crown:cloud:azure-sqlmi-data"
		sqlStep := "One or more Azure SQL Managed Instances expose a public data endpoint to the internet."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			sqlStep = fmt.Sprintf("The public data endpoint is turned on for %s.", names)
		case f.WrongTotal > 0:
			sqlStep = fmt.Sprintf("The public data endpoint is turned on for %s in Azure.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-SQLMI-PUBLIC",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "internet",
			CrownJewel:      "SQL Managed Instance databases in Azure",
			Likelihood:      cloudLikelihood(fmt.Sprintf("The public data endpoint on %s can be reached over the internet.", names), svc),
			BusinessRisk:    "Outsiders can probe database sign-ins directly and steal or alter data if credentials are leaked or weak.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Reconnaissance", "Initial Access"},
			MITRETechniques: []string{"T1595", "T1190"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "The internet", Sublabel: "Public data endpoint", Severity: sev},
				{ID: vulnID, Type: NodeNetwork, Label: "Public SQL Managed Instance endpoint", Sublabel: cloudNames(f, 2, "instance", "instances"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "SQL Managed Instance databases in Azure", Sublabel: target, Severity: "critical"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1595", Label: "Reach public database endpoint", Evidence: f.Found, Exploitability: 0.88},
				{From: vulnID, To: crownID, TechniqueID: "T1190", Label: "Probe sign-in and database service", Evidence: fmt.Sprintf("Public data endpoint enabled on %s", names), Exploitability: 0.84},
			},
			Steps: []string{
				sqlStep,
				"Anyone on the internet can reach the SQL Managed Instance data endpoint directly.",
				"An attacker tests leaked credentials or exploits a service flaw to read or modify database records.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Turn off the public data endpoint on Azure SQL Managed Instances", "perimeter_firewall", "ISM-1416"),
			},
			DefenderKQL: "AzureDiagnostics\n| where TimeGenerated > ago(7d)\n| where ResourceType =~ \"MANAGEDINSTANCES\"\n| extend Instance = tostring(column_ifexists(\"Resource\", \"\")), Action = tostring(column_ifexists(\"action_name_s\", \"\")), ClientIP = tostring(column_ifexists(\"client_ip_s\", \"\"))\n| summarize Events=count(), Callers=dcount(ClientIP) by Instance, Action",
		})
	}

	if f, ok := failed["AZ-SQL-FIREWALL"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "SQL firewall rule", "SQL firewall rules")
		score := 88
		sev := cloudRiskSeverity(score)
		title := agree(n, "An Azure SQL firewall rule opens a database server broadly", "Azure SQL firewall rules open database servers broadly")
		entryID := "entry:cloud:azure-sql-firewall"
		vulnID := "vuln:cloud:az-sql-firewall"
		crownID := "crown:cloud:azure-sql-firewall-data"
		fwStep := "One or more Azure SQL firewall rules allow all internet addresses or all Azure services."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			fwStep = fmt.Sprintf("The SQL firewall %s %s allow all internet addresses or all Azure services.", agree(n, "rule", "rules"), names)
		case f.WrongTotal > 0:
			fwStep = fmt.Sprintf("%s in Azure allow all internet addresses or all Azure services.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-SQL-FIREWALL",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "internet",
			CrownJewel:      "Azure SQL databases",
			Likelihood:      cloudLikelihood(fmt.Sprintf("Broad SQL firewall rules (%s) let strangers reach Azure SQL servers directly.", names), svc),
			BusinessRisk:    "Anyone on the internet or in another Azure customer account can reach your database sign-in directly.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Reconnaissance", "Initial Access", "Collection"},
			MITRETechniques: []string{"T1595", "T1190", "T1530"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "The internet", Sublabel: "Broad SQL firewall rule", Severity: sev},
				{ID: vulnID, Type: NodeNetwork, Label: "Open SQL firewall rule", Sublabel: cloudNames(f, 2, "rule", "rules"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Azure SQL databases", Sublabel: target, Severity: "critical"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1595", Label: "Reach Azure SQL server through broad rule", Evidence: f.Found, Exploitability: 0.90},
				{From: vulnID, To: crownID, TechniqueID: "T1190", Label: "Probe sign-in and database access", Evidence: fmt.Sprintf("Broad SQL firewall rule: %s", names), Exploitability: 0.86},
			},
			Steps: []string{
				fwStep,
				"An attacker connects directly to the Azure SQL server from the internet or another Azure account.",
				"They try leaked or guessed credentials to read, change or delete stored database records.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Remove broad internet and Azure-wide SQL firewall rules", "perimeter_firewall", "ISM-1416"),
			},
			DefenderKQL: "AzureDiagnostics\n| where TimeGenerated > ago(7d)\n| where ResourceType =~ \"SERVERS\"\n| extend Server = tostring(column_ifexists(\"Resource\", \"\")), Action = tostring(column_ifexists(\"action_name_s\", \"\")), ClientIP = tostring(column_ifexists(\"client_ip_s\", \"\"))\n| summarize Events=count(), Callers=dcount(ClientIP) by Server, Action",
		})
	}

	if f, ok := failed["AZ-MHSM-NETWORK"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "Managed HSM", "Managed HSMs")
		score := 86
		sev := cloudRiskSeverity(score)
		title := agree(n, "An Azure Managed HSM accepts connections from the internet", "Azure Managed HSMs accept connections from the internet")
		entryID := "entry:cloud:azure-mhsm-network"
		vulnID := "vuln:cloud:az-mhsm-network"
		crownID := "crown:cloud:azure-mhsm-keys"
		mhsmStep := "One or more Azure Managed HSMs allow connections from public networks."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			mhsmStep = fmt.Sprintf("Public network access is allowed on %s.", names)
		case f.WrongTotal > 0:
			mhsmStep = fmt.Sprintf("Public network access is allowed on %s in Azure.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-MHSM-NETWORK",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "internet",
			CrownJewel:      "Cryptographic keys in Azure Managed HSM",
			Likelihood:      cloudLikelihood(fmt.Sprintf("Network access to %s is open to public addresses.", names), svc),
			BusinessRisk:    "An attacker who steals a key management credential can use or destroy cryptographic keys from anywhere on the internet.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Reconnaissance", "Initial Access"},
			MITRETechniques: []string{"T1595", "T1190"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "The internet", Sublabel: "Public network access", Severity: sev},
				{ID: vulnID, Type: NodeNetwork, Label: "Open Managed HSM network access", Sublabel: cloudNames(f, 2, "HSM", "HSMs"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Cryptographic keys in Azure Managed HSM", Sublabel: target, Severity: "critical"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1595", Label: "Reach Managed HSM endpoint", Evidence: f.Found, Exploitability: 0.86},
				{From: vulnID, To: crownID, TechniqueID: "T1190", Label: "Target key management operations", Evidence: fmt.Sprintf("Public network access allowed on %s", names), Exploitability: 0.84},
			},
			Steps: []string{
				mhsmStep,
				"Anyone on the internet can reach the Managed HSM endpoint directly without private networking.",
				"A leaked credential or configuration flaw lets an attacker perform key operations or erase critical keys.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Restrict network access on Azure Managed HSMs", "perimeter_firewall", "ISM-1416"),
			},
			DefenderKQL: "AzureDiagnostics\n| where TimeGenerated > ago(7d)\n| where ResourceType =~ \"MANAGEDHSMS\"\n| extend HSM = tostring(column_ifexists(\"Resource\", \"\")), Op = tostring(column_ifexists(\"OperationName\", \"\")), CallerIP = tostring(column_ifexists(\"CallerIPAddress\", \"\"))\n| summarize Calls=count(), Callers=dcount(CallerIP) by HSM, Op",
		})
	}

	if f, ok := failed["AZ-APIM-NETWORK"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "API Management service", "API Management services")
		score := 78
		sev := cloudRiskSeverity(score)
		title := agree(n, "An Azure API Management gateway allows public network access", "Azure API Management gateways allow public network access")
		entryID := "entry:cloud:azure-apim-network"
		vulnID := "vuln:cloud:az-apim-network"
		crownID := "crown:cloud:azure-apim-apis"
		apimStep := "One or more Azure API Management services allow public network access."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			apimStep = fmt.Sprintf("Public network access is turned on for %s.", names)
		case f.WrongTotal > 0:
			apimStep = fmt.Sprintf("Public network access is turned on for %s in Azure.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-APIM-NETWORK",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "internet",
			CrownJewel:      "Internal APIs behind Azure API Management",
			Likelihood:      cloudLikelihood(fmt.Sprintf("The gateway endpoint on %s can be reached from public networks.", names), svc),
			BusinessRisk:    "Outsiders can probe published API routes and abuse weak keys or misconfigured policies to reach backend services.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Reconnaissance", "Initial Access"},
			MITRETechniques: []string{"T1595", "T1190"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "The internet", Sublabel: "Public API gateway", Severity: sev},
				{ID: vulnID, Type: NodeNetwork, Label: "Public API Management endpoint", Sublabel: cloudNames(f, 2, "gateway", "gateways"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Internal APIs behind Azure API Management", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1595", Label: "Reach public API gateway", Evidence: f.Found, Exploitability: 0.84},
				{From: vulnID, To: crownID, TechniqueID: "T1190", Label: "Probe routes and backend services", Evidence: fmt.Sprintf("Public network access enabled on %s", names), Exploitability: 0.78},
			},
			Steps: []string{
				apimStep,
				"Anyone on the internet can send requests to the Azure API Management gateway.",
				"An attacker tests API keys, legacy policies or backend routes to read or modify internal data.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Turn off public network access on Azure API Management services", "perimeter_firewall", "ISM-1416"),
			},
			DefenderKQL: "AzureDiagnostics\n| where TimeGenerated > ago(7d)\n| where ResourceType =~ \"SERVICE\" and Category =~ \"GatewayLogs\"\n| extend Gateway = tostring(column_ifexists(\"Resource\", \"\")), CallerIP = tostring(column_ifexists(\"callerIpAddress_s\", \"\")), Status = tostring(column_ifexists(\"responseCode_d\", \"\"))\n| summarize Calls=count(), Callers=dcount(CallerIP) by Gateway, Status",
		})
	}

	if f, ok := failed["AZ-CONTAINERAPP-ENV-NETWORK"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "Container Apps environment", "Container Apps environments")
		score := 76
		sev := cloudRiskSeverity(score)
		title := agree(n, "An Azure Container Apps environment allows public network access", "Azure Container Apps environments allow public network access")
		entryID := "entry:cloud:azure-containerapp-env"
		vulnID := "vuln:cloud:az-containerapp-env-network"
		crownID := "crown:cloud:azure-containerapp-env-workloads"
		envStep := "Public network access is turned on for one or more Azure Container Apps environments."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			envStep = fmt.Sprintf("Public network access is turned on for %s.", names)
		case f.WrongTotal > 0:
			envStep = fmt.Sprintf("Public network access is turned on for %s in Azure.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-CONTAINERAPP-ENV",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "internet",
			CrownJewel:      "Containerised workloads and application secrets",
			Likelihood:      cloudLikelihood(fmt.Sprintf("The managed environment %s accepts connections from public networks.", names), svc),
			BusinessRisk:    "Outsiders can probe hosted apps and environment ingress endpoints directly from the internet.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Initial Access", "Credential Access"},
			MITRETechniques: []string{"T1190", "T1552"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "The internet", Sublabel: "Public network access", Severity: sev},
				{ID: vulnID, Type: NodeNetwork, Label: "Public Container Apps environment", Sublabel: cloudNames(f, 2, "environment", "environments"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Containerised workloads and application secrets", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1190", Label: "Reach public Container Apps environment", Evidence: f.Found, Exploitability: 0.82},
				{From: vulnID, To: crownID, TechniqueID: "T1552", Label: "Probe workloads and steal application secrets", Evidence: fmt.Sprintf("Public network access enabled on %s", names), Exploitability: 0.76},
			},
			Steps: []string{
				envStep,
				"Anyone on the internet can reach ingress and environment endpoints hosted inside the managed environment.",
				"An attacker probes containerised apps for flaws or leaked secrets to gain execution inside the environment.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Disable public network access on Azure Container Apps environments", "cloud_config", "ISM-1416"),
			},
			DefenderKQL: "AzureDiagnostics\n| where TimeGenerated > ago(7d)\n| where ResourceType =~ \"MANAGEDENVIRONMENTS\"\n| extend Environment = tostring(column_ifexists(\"Resource\", \"\")), CategoryName = tostring(column_ifexists(\"Category\", \"\")), Action = tostring(column_ifexists(\"OperationName\", \"\")), CallerIP = tostring(column_ifexists(\"callerIpAddress_s\", \"\"))\n| summarize Calls=count(), Callers=dcount(CallerIP) by Environment, CategoryName, Action",
		})
	}

	if f, ok := failed["AZ-COSMOS-META-WRITE"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "Cosmos DB account", "Cosmos DB accounts")
		score := 78
		sev := cloudRiskSeverity(score)
		title := agree(n, "An Azure Cosmos DB account lets leaked keys alter database metadata", "Azure Cosmos DB accounts let leaked keys alter database metadata")
		entryID := "entry:cloud:azure-cosmos-meta-write"
		vulnID := "vuln:cloud:az-cosmos-meta-write"
		crownID := "crown:cloud:azure-cosmos-metadata"
		cosmosStep := "One or more Azure Cosmos DB accounts allow account keys to modify databases, containers and throughput settings."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			cosmosStep = fmt.Sprintf("Key-based metadata write access is allowed on %s.", names)
		case f.WrongTotal > 0:
			cosmosStep = fmt.Sprintf("Key-based metadata write access is allowed on %s in Azure.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-COSMOS-KEY-WRITE",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "Cosmos DB databases, containers and throughput settings",
			Likelihood:      cloudLikelihood(fmt.Sprintf("Account keys can change database structure and throughput on %s outside Azure RBAC.", names), svc),
			BusinessRisk:    "A leaked data-plane key lets an attacker alter or delete Cosmos DB databases and containers without an Azure RBAC role.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Credential Access", "Persistence"},
			MITRETechniques: []string{"T1552", "T1098"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "A leaked Cosmos DB account key", Sublabel: "Bypasses Azure RBAC", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Key-based metadata write enabled", Sublabel: cloudNames(f, 2, "account", "accounts"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Cosmos DB databases, containers and throughput settings", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1552", Label: "Authenticate with a leaked data-plane key", Evidence: f.Found, Exploitability: 0.84},
				{From: vulnID, To: crownID, TechniqueID: "T1098", Label: "Alter or remove databases and containers", Evidence: fmt.Sprintf("Key-based metadata write enabled on %s", names), Exploitability: 0.80},
			},
			Steps: []string{
				cosmosStep,
				"An attacker obtains an account key from code, logs or an application setting.",
				"They use the key directly to modify or delete databases, containers and throughput outside Azure RBAC.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Disable key-based metadata write access on Azure Cosmos DB accounts", "cloud_config", "E8-P5 / ISM-1508"),
			},
			DefenderKQL: "AzureDiagnostics\n| where TimeGenerated > ago(7d)\n| where ResourceType =~ \"DATABASEACCOUNTS\"\n| extend Account = tostring(column_ifexists(\"Resource\", \"\")), Action = tostring(column_ifexists(\"OperationName\", \"\")), AuthType = tostring(column_ifexists(\"authMechanism_s\", \"\")), CallerIP = tostring(column_ifexists(\"clientIpAddress_s\", \"\"))\n| summarize Calls=count(), Callers=dcount(CallerIP) by Account, Action, AuthType",
		})
	}

	if f, ok := failed["AZ-AKS-NET-POLICY"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "AKS cluster", "AKS clusters")
		score := 72
		sev := cloudRiskSeverity(score)
		title := agree(n, "An AKS cluster allows unrestricted pod-to-pod lateral movement", "AKS clusters allow unrestricted pod-to-pod lateral movement")
		entryID := "entry:cloud:azure-aks-net-policy"
		vulnID := "vuln:cloud:az-aks-net-policy"
		crownID := "crown:cloud:azure-aks-workloads"
		aksStep := "One or more AKS clusters do not enable a Kubernetes network policy plugin."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			aksStep = fmt.Sprintf("No Kubernetes network policy plugin is enabled on %s.", names)
		case f.WrongTotal > 0:
			aksStep = fmt.Sprintf("No Kubernetes network policy plugin is enabled on %s in Azure.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-AKS-NET-POLICY",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "network",
			CrownJewel:      "Cluster workloads and service secrets in AKS",
			Likelihood:      cloudLikelihood(fmt.Sprintf("Pods in %s can reach every other pod and service with no network policy restriction.", names), svc),
			BusinessRisk:    "One compromised pod can scan and reach every other service and namespace inside the cluster.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Discovery", "Lateral Movement"},
			MITRETechniques: []string{"T1046", "T1021"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "A compromised cluster pod", Sublabel: "Unsegmented cluster network", Severity: sev},
				{ID: vulnID, Type: NodeNetwork, Label: "No AKS network policy plugin", Sublabel: cloudNames(f, 2, "cluster", "clusters"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Cluster workloads and service secrets in AKS", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1046", Label: "Scan services across namespaces", Evidence: f.Found, Exploitability: 0.80},
				{From: vulnID, To: crownID, TechniqueID: "T1021", Label: "Connect freely to internal workloads", Evidence: fmt.Sprintf("No network policy plugin on %s", names), Exploitability: 0.76},
			},
			Steps: []string{
				aksStep,
				"An attacker gains code execution inside a single pod running in the cluster.",
				"With no network policy plugin active, they scan and reach services across every namespace.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Enable a Kubernetes network policy plugin on AKS clusters", "cloud_config", "ISM-1416"),
			},
			DefenderKQL: "AzureDiagnostics\n| where TimeGenerated > ago(7d)\n| where ResourceType =~ \"MANAGEDCLUSTERS\"\n| extend Cluster = tostring(column_ifexists(\"Resource\", \"\")), CategoryName = tostring(column_ifexists(\"Category\", \"\")), Action = tostring(column_ifexists(\"OperationName\", \"\"))\n| summarize Events=count() by Cluster, CategoryName, Action",
		})
	}

	if f, ok := failed["AZ-VMSS-TRUSTED-LAUNCH"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "virtual machine scale set", "virtual machine scale sets")
		score := 74
		sev := cloudRiskSeverity(score)
		title := agree(n, "An Azure virtual machine scale set lacks Trusted Launch protections", "Azure virtual machine scale sets lack Trusted Launch protections")
		entryID := "entry:cloud:azure-vmss-untrusted"
		vulnID := "vuln:cloud:az-vmss-trusted-launch"
		crownID := "crown:cloud:azure-vmss-instances"
		vmssStep := "One or more Azure virtual machine scale sets do not enforce Trusted Launch, Secure Boot and vTPM."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			vmssStep = fmt.Sprintf("Trusted Launch, Secure Boot or vTPM is missing on %s.", names)
		case f.WrongTotal > 0:
			vmssStep = fmt.Sprintf("Trusted Launch, Secure Boot or vTPM is missing on %s in Azure.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-VMSS-UNTRUSTED",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "network",
			CrownJewel:      "Scale set instances and managed identity tokens",
			Likelihood:      cloudLikelihood(fmt.Sprintf("Instances in %s start without verified Trusted Launch, Secure Boot and vTPM protections.", names), svc),
			BusinessRisk:    "Bootkits or unsigned kernel changes can persist beneath security agents and steal managed identity tokens from scale set instances.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Persistence", "Credential Access"},
			MITRETechniques: []string{"T1542.003", "T1552"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "A compromised scale set instance", Sublabel: "Without verified boot", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Trusted Launch missing on scale set", Sublabel: cloudNames(f, 2, "scale set", "scale sets"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Scale set instances and managed identity tokens", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1542.003", Label: "Modify boot chain without Secure Boot checks", Evidence: f.Found, Exploitability: 0.78},
				{From: vulnID, To: crownID, TechniqueID: "T1552", Label: "Persist and steal managed identity tokens", Evidence: fmt.Sprintf("Trusted Launch missing on %s", names), Exploitability: 0.76},
			},
			Steps: []string{
				vmssStep,
				"An attacker with local access modifies the bootloader or loads unsigned kernel code without Secure Boot blocking it.",
				"Persistent code survives restarts beneath endpoint agents and steals managed identity tokens.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Enable Trusted Launch with Secure Boot and vTPM on Azure VM scale sets", "cloud_config", "ISM-1490"),
			},
			DefenderKQL: "AzureDiagnostics\n| where TimeGenerated > ago(7d)\n| where ResourceType =~ \"VIRTUALMACHINESCALESETS\"\n| extend ScaleSet = tostring(column_ifexists(\"Resource\", \"\")), Action = tostring(column_ifexists(\"OperationName\", \"\")), Result = tostring(column_ifexists(\"ResultType\", \"\"))\n| summarize Calls=count() by ScaleSet, Action, Result",
		})
	}

	if f, ok := failed["AZ-DISK-PUBLIC"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "managed disk", "managed disks")
		score := 76
		sev := cloudRiskSeverity(score)
		title := agree(n, "An Azure managed disk allows public network access", "Azure managed disks allow public network access")
		entryID := "entry:cloud:azure-disk-public"
		vulnID := "vuln:cloud:az-disk-public"
		crownID := "crown:cloud:azure-disks"
		diskStep := "Public network access is turned on for one or more Azure managed disks."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			diskStep = fmt.Sprintf("Public network access is turned on for %s.", names)
		case f.WrongTotal > 0:
			diskStep = fmt.Sprintf("Public network access is turned on for %s in Azure.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-DISK-PUBLIC",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "internet",
			CrownJewel:      "Virtual machine disks in Azure",
			Likelihood:      cloudLikelihood(fmt.Sprintf("Public network access is allowed on %s.", names), svc),
			BusinessRisk:    "Anyone with a shared access link or disk permission can export a copy of the disk from anywhere on the internet.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Reconnaissance", "Collection"},
			MITRETechniques: []string{"T1595", "T1530"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "The internet", Sublabel: "Public disk access", Severity: sev},
				{ID: vulnID, Type: NodeNetwork, Label: "Public network access on disk", Sublabel: cloudNames(f, 2, "disk", "disks"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Virtual machine disks in Azure", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1595", Label: "Reach disk export endpoint over the internet", Evidence: f.Found, Exploitability: 0.80},
				{From: vulnID, To: crownID, TechniqueID: "T1530", Label: "Export virtual machine disk snapshot", Evidence: fmt.Sprintf("Public access enabled on %s", names), Exploitability: 0.76},
			},
			Steps: []string{
				diskStep,
				"Anyone who obtains a shared access link or export permission can reach the disk directly from the internet.",
				"They download a full copy of the virtual machine disk to inspect files, credentials and internal configuration offline.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Turn off public network access on Azure managed disks", "cloud_config", "ISM-1420"),
			},
			DefenderKQL: "AzureDiagnostics\n| where TimeGenerated > ago(7d)\n| where ResourceType =~ \"DISKS\"\n| extend Disk = tostring(column_ifexists(\"Resource\", \"\")), Action = tostring(column_ifexists(\"OperationName\", \"\")), Result = tostring(column_ifexists(\"ResultType\", \"\")), Caller = tostring(column_ifexists(\"callerIpAddress_s\", \"\"))\n| summarize Calls=count(), Callers=dcount(Caller) by Disk, Action, Result",
		})
	}

	if f, ok := failed["AZ-SNAPSHOT-PUBLIC"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "disk snapshot", "disk snapshots")
		score := 76
		sev := cloudRiskSeverity(score)
		title := agree(n, "An Azure disk snapshot allows public network access", "Azure disk snapshots allow public network access")
		entryID := "entry:cloud:azure-snapshot-public"
		vulnID := "vuln:cloud:az-snapshot-public"
		crownID := "crown:cloud:azure-snapshots"
		step := "Public network access is turned on for one or more Azure disk snapshots."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			step = fmt.Sprintf("Public network access is turned on for %s.", names)
		case f.WrongTotal > 0:
			step = fmt.Sprintf("Public network access is turned on for %s in Azure.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-SNAPSHOT-PUBLIC",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "internet",
			CrownJewel:      "Virtual machine snapshots in Azure",
			Likelihood:      cloudLikelihood(fmt.Sprintf("Public network access is allowed on %s.", names), svc),
			BusinessRisk:    "Anyone with a shared access link or snapshot export permission can download a full disk copy from anywhere on the internet.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Reconnaissance", "Collection"},
			MITRETechniques: []string{"T1595", "T1530"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "The internet", Sublabel: "Public snapshot access", Severity: sev},
				{ID: vulnID, Type: NodeNetwork, Label: "Public network access on snapshot", Sublabel: cloudNames(f, 2, "snapshot", "snapshots"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Virtual machine snapshots in Azure", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1595", Label: "Reach snapshot export endpoint over the internet", Evidence: f.Found, Exploitability: 0.80},
				{From: vulnID, To: crownID, TechniqueID: "T1530", Label: "Export disk snapshot offline", Evidence: fmt.Sprintf("Public access enabled on %s", names), Exploitability: 0.76},
			},
			Steps: []string{
				step,
				"Anyone who obtains a shared access link or export permission can reach the snapshot directly from the internet.",
				"They download a full copy of the snapshot to inspect files, credentials and internal configuration offline.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Turn off public network access on Azure disk snapshots", "cloud_config", "ISM-1420"),
			},
			DefenderKQL: "AzureActivity\n| where TimeGenerated > ago(14d)\n| where OperationNameValue has_any (\"Microsoft.Compute/snapshots/beginGetAccess\", \"Microsoft.Compute/snapshots/write\")\n| project TimeGenerated, OperationNameValue, ActivityStatusValue, Caller, CallerIpAddress, ResourceGroup, SubscriptionId\n| order by TimeGenerated desc",
		})
	}

	if f, ok := failed["AZ-SNAPSHOT-ENTRA-AUTH"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "disk snapshot", "disk snapshots")
		score := 72
		sev := cloudRiskSeverity(score)
		title := agree(n, "An Azure disk snapshot does not require Entra ID sign-in for downloads", "Azure disk snapshots do not require Entra ID sign-in for downloads")
		entryID := "entry:cloud:azure-snapshot-auth"
		vulnID := "vuln:cloud:az-snapshot-auth"
		crownID := "crown:cloud:azure-snapshots-auth"
		step := "One or more Azure disk snapshots allow shared access signature exports and downloads without Entra ID authorisation."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			step = fmt.Sprintf("Entra ID authorisation is not required for exports and downloads on %s.", names)
		case f.WrongTotal > 0:
			step = fmt.Sprintf("Entra ID authorisation is not required for exports and downloads on %s in Azure.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-SNAPSHOT-AUTH",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "Virtual machine snapshots and stored files in Azure",
			Likelihood:      cloudLikelihood(fmt.Sprintf("Exports and downloads on %s do not require Entra ID authorisation.", names), svc),
			BusinessRisk:    "Anyone holding a leaked snapshot shared access link can download a full disk image without signing in to Entra ID.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Credential Access", "Collection"},
			MITRETechniques: []string{"T1552", "T1530"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "A leaked snapshot access link", Sublabel: "No Entra ID check", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Entra ID snapshot auth disabled", Sublabel: cloudNames(f, 2, "snapshot", "snapshots"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Virtual machine snapshots and stored files in Azure", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1552", Label: "Use a shared access link without Entra ID", Evidence: f.Found, Exploitability: 0.78},
				{From: vulnID, To: crownID, TechniqueID: "T1530", Label: "Download a copy of the snapshot", Evidence: fmt.Sprintf("Entra ID authorisation not required on %s", names), Exploitability: 0.76},
			},
			Steps: []string{
				step,
				"An attacker obtains a shared access link for the snapshot from logs, scripts or a compromised operator session.",
				"Because Entra ID sign-in is not enforced, they download a full snapshot copy to read stored files and credentials offline.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Require Entra ID authorisation on Azure disk snapshots", "cloud_config", "E8-P5 / ISM-1508"),
			},
			DefenderKQL: "AzureActivity\n| where TimeGenerated > ago(14d)\n| where OperationNameValue has \"Microsoft.Compute/snapshots/beginGetAccess\"\n| project TimeGenerated, OperationNameValue, ActivityStatusValue, Caller, CallerIpAddress, ResourceGroup, SubscriptionId\n| order by TimeGenerated desc",
		})
	}

	if f, ok := failed["AZ-DISK-ENTRA-AUTH"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "managed disk", "managed disks")
		score := 72
		sev := cloudRiskSeverity(score)
		title := agree(n, "An Azure managed disk does not require Entra ID sign-in for downloads", "Azure managed disks do not require Entra ID sign-in for downloads")
		entryID := "entry:cloud:azure-disk-auth"
		vulnID := "vuln:cloud:az-disk-auth"
		crownID := "crown:cloud:azure-disks-auth"
		diskStep := "One or more Azure managed disks allow shared access signature uploads and downloads without Entra ID authorisation."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			diskStep = fmt.Sprintf("Entra ID authorisation is not required for uploads and downloads on %s.", names)
		case f.WrongTotal > 0:
			diskStep = fmt.Sprintf("Entra ID authorisation is not required for uploads and downloads on %s in Azure.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-DISK-AUTH",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "Virtual machine disks and stored files in Azure",
			Likelihood:      cloudLikelihood(fmt.Sprintf("Uploads and downloads on %s do not require Entra ID authorisation.", names), svc),
			BusinessRisk:    "Anyone holding a leaked disk shared access link can download a full disk image without signing in to Entra ID.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Credential Access", "Collection"},
			MITRETechniques: []string{"T1552", "T1530"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "A leaked disk access link", Sublabel: "No Entra ID check", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Entra ID disk auth disabled", Sublabel: cloudNames(f, 2, "disk", "disks"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Virtual machine disks and stored files in Azure", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1552", Label: "Use a shared access link without Entra ID", Evidence: f.Found, Exploitability: 0.78},
				{From: vulnID, To: crownID, TechniqueID: "T1530", Label: "Download a copy of the disk", Evidence: fmt.Sprintf("Entra ID authorisation not required on %s", names), Exploitability: 0.76},
			},
			Steps: []string{
				diskStep,
				"An attacker obtains a shared access link for the disk from logs, scripts or a compromised operator session.",
				"Because Entra ID sign-in is not enforced, they download a full disk copy to read stored files and credentials offline.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Require Entra ID authorisation on Azure managed disks", "cloud_config", "E8-P5 / ISM-1508"),
			},
			DefenderKQL: "AzureDiagnostics\n| where TimeGenerated > ago(7d)\n| where ResourceType =~ \"DISKS\"\n| extend Disk = tostring(column_ifexists(\"Resource\", \"\")), Action = tostring(column_ifexists(\"OperationName\", \"\")), Result = tostring(column_ifexists(\"ResultType\", \"\")), Caller = tostring(column_ifexists(\"callerIpAddress_s\", \"\"))\n| summarize Calls=count(), Callers=dcount(Caller) by Disk, Action, Result",
		})
	}

	if f, ok := failed["AZ-SNAPSHOT-PUBLIC"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "disk snapshot", "disk snapshots")
		score := 76
		sev := cloudRiskSeverity(score)
		title := agree(n, "An Azure disk snapshot allows public network access", "Azure disk snapshots allow public network access")
		entryID := "entry:cloud:azure-snapshot-public"
		vulnID := "vuln:cloud:az-snapshot-public"
		crownID := "crown:cloud:azure-snapshots"
		step := "Public network access is turned on for one or more Azure disk snapshots."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			step = fmt.Sprintf("Public network access is turned on for %s.", names)
		case f.WrongTotal > 0:
			step = fmt.Sprintf("Public network access is turned on for %s in Azure.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-SNAPSHOT-PUBLIC",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "internet",
			CrownJewel:      "Virtual machine snapshots in Azure",
			Likelihood:      cloudLikelihood(fmt.Sprintf("Public network access is allowed on %s.", names), svc),
			BusinessRisk:    "Anyone with a shared access link or snapshot export permission can download a full disk copy from anywhere on the internet.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Reconnaissance", "Collection"},
			MITRETechniques: []string{"T1595", "T1530"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "The internet", Sublabel: "Public snapshot access", Severity: sev},
				{ID: vulnID, Type: NodeNetwork, Label: "Public network access on snapshot", Sublabel: cloudNames(f, 2, "snapshot", "snapshots"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Virtual machine snapshots in Azure", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1595", Label: "Reach snapshot export endpoint over the internet", Evidence: f.Found, Exploitability: 0.80},
				{From: vulnID, To: crownID, TechniqueID: "T1530", Label: "Export disk snapshot offline", Evidence: fmt.Sprintf("Public access enabled on %s", names), Exploitability: 0.76},
			},
			Steps: []string{
				step,
				"Anyone who obtains a shared access link or export permission can reach the snapshot directly from the internet.",
				"They download a full copy of the snapshot to inspect files, credentials and internal configuration offline.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Turn off public network access on Azure disk snapshots", "cloud_config", "ISM-1420"),
			},
			DefenderKQL: "AzureActivity\n| where TimeGenerated > ago(14d)\n| where OperationNameValue has_any (\"Microsoft.Compute/snapshots/beginGetAccess\", \"Microsoft.Compute/snapshots/write\")\n| project TimeGenerated, OperationNameValue, ActivityStatusValue, Caller, CallerIpAddress, ResourceGroup, SubscriptionId\n| order by TimeGenerated desc",
		})
	}

	if f, ok := failed["AZ-SNAPSHOT-ENTRA-AUTH"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "disk snapshot", "disk snapshots")
		score := 72
		sev := cloudRiskSeverity(score)
		title := agree(n, "An Azure disk snapshot does not require Entra ID sign-in for downloads", "Azure disk snapshots do not require Entra ID sign-in for downloads")
		entryID := "entry:cloud:azure-snapshot-auth"
		vulnID := "vuln:cloud:az-snapshot-auth"
		crownID := "crown:cloud:azure-snapshots-auth"
		step := "One or more Azure disk snapshots allow shared access signature exports and downloads without Entra ID authorisation."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			step = fmt.Sprintf("Entra ID authorisation is not required for exports and downloads on %s.", names)
		case f.WrongTotal > 0:
			step = fmt.Sprintf("Entra ID authorisation is not required for exports and downloads on %s in Azure.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-SNAPSHOT-AUTH",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "Virtual machine snapshots and stored files in Azure",
			Likelihood:      cloudLikelihood(fmt.Sprintf("Exports and downloads on %s do not require Entra ID authorisation.", names), svc),
			BusinessRisk:    "Anyone holding a leaked snapshot shared access link can download a full disk image without signing in to Entra ID.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Credential Access", "Collection"},
			MITRETechniques: []string{"T1552", "T1530"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "A leaked snapshot access link", Sublabel: "No Entra ID check", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Entra ID snapshot auth disabled", Sublabel: cloudNames(f, 2, "snapshot", "snapshots"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Virtual machine snapshots and stored files in Azure", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1552", Label: "Use a shared access link without Entra ID", Evidence: f.Found, Exploitability: 0.78},
				{From: vulnID, To: crownID, TechniqueID: "T1530", Label: "Download a copy of the snapshot", Evidence: fmt.Sprintf("Entra ID authorisation not required on %s", names), Exploitability: 0.76},
			},
			Steps: []string{
				step,
				"An attacker obtains a shared access link for the snapshot from logs, scripts or a compromised operator session.",
				"Because Entra ID sign-in is not enforced, they download a full snapshot copy to read stored files and credentials offline.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Require Entra ID authorisation on Azure disk snapshots", "cloud_config", "E8-P5 / ISM-1508"),
			},
			DefenderKQL: "AzureActivity\n| where TimeGenerated > ago(14d)\n| where OperationNameValue has \"Microsoft.Compute/snapshots/beginGetAccess\"\n| project TimeGenerated, OperationNameValue, ActivityStatusValue, Caller, CallerIpAddress, ResourceGroup, SubscriptionId\n| order by TimeGenerated desc",
		})
	}

	fVMSSH, hasVMSSH := failed["AZ-VM-SSH-PASSWORD"]
	fVMSSSSSH, hasVMSSSSSH := failed["AZ-VMSS-SSH-PASSWORD"]
	if hasVMSSH || hasVMSSSSSH {
		var actions []RemediationAction
		var active []cloud.Finding
		var steps []string
		var gaps []string
		blast := 0
		if hasVMSSH {
			active = append(active, fVMSSH)
			blast += maxInt(cloudCount(fVMSSH), 1)
			names := cloudNames(fVMSSH, 3, "Linux virtual machine", "Linux virtual machines")
			steps = append(steps, fmt.Sprintf("SSH password sign-in is allowed on %s.", names))
			gaps = append(gaps, cloudGapPhrase(fVMSSH.Problem))
			actions = append(actions, cloudAction(cloud.Azure, fVMSSH, "Disable SSH password sign-in on Linux virtual machines", "cloud_config", "E8-MFA / ISM-1508"))
		}
		if hasVMSSSSSH {
			active = append(active, fVMSSSSSH)
			blast += maxInt(cloudCount(fVMSSSSSH), 1)
			names := cloudNames(fVMSSSSSH, 3, "Linux virtual machine scale set", "Linux virtual machine scale sets")
			steps = append(steps, fmt.Sprintf("SSH password sign-in is allowed on %s.", names))
			gaps = append(gaps, cloudGapPhrase(fVMSSSSSH.Problem))
			actions = append(actions, cloudAction(cloud.Azure, fVMSSSSSH, "Disable SSH password sign-in on Linux scale sets", "cloud_config", "E8-MFA / ISM-1508"))
		}
		steps = append(steps, "An attacker tries guessed or stolen passwords over SSH to gain shell access without an SSH key or Entra ID login.")
		title := "Linux machines in Azure allow SSH password sign-in"
		if hasVMSSH && !hasVMSSSSSH {
			title = agree(cloudCount(fVMSSH), "A Linux virtual machine in Azure allows SSH password sign-in", "Linux virtual machines in Azure allow SSH password sign-in")
		} else if !hasVMSSH && hasVMSSSSSH {
			title = agree(cloudCount(fVMSSSSSH), "A Linux scale set in Azure allows SSH password sign-in", "Linux scale sets in Azure allow SSH password sign-in")
		}
		score := 76
		sev := cloudRiskSeverity(score)
		entryID := "entry:cloud:azure-vm-ssh"
		vulnID := "vuln:cloud:az-vm-ssh-password"
		crownID := "crown:cloud:azure-linux-shell"
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-VM-SSH-PASSWORD",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "network",
			CrownJewel:      "Linux servers and workload secrets in Azure",
			Likelihood:      cloudLikelihood(fmt.Sprintf("In %s, %s.", target, andList(gaps)), svc),
			BusinessRisk:    "An attacker who guesses or steals a password can sign in over SSH and take control of the Linux server.",
			BlastRadius:     blast,
			MITRETactics:    []string{"Lateral Movement", "Credential Access"},
			MITRETechniques: []string{"T1021.004", "T1110"},
			AffectedHosts:   cloudAffectedHosts(svc, active, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "A reachable network", Sublabel: "SSH port 22", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "SSH password sign-in enabled", Sublabel: countOf(len(actions), "Linux compute group", "Linux compute groups"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Linux servers and workload secrets in Azure", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1110", Label: "Try passwords against SSH", Evidence: andList(gaps), Exploitability: 0.80},
				{From: vulnID, To: crownID, TechniqueID: "T1021.004", Label: "Sign in to a Linux shell", Evidence: fmt.Sprintf("SSH password sign-in allowed in %s", target), Exploitability: 0.78},
			},
			Steps:         steps,
			BreakTheChain: actions,
			DefenderKQL:   "DeviceLogonEvents\n| where Timestamp > ago(7d)\n| where ActionType == \"LogonFailed\" and isnotempty(RemoteIP)\n| summarize FailedLogons=count(), Accounts=make_set(AccountName, 10) by DeviceName, RemoteIP\n| where FailedLogons >= 10\n| order by FailedLogons desc",
		})
	}

	if f, ok := failed["AZ-LOGICAPP-TRIGGERS"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "Logic App", "Logic Apps")
		score := 78
		sev := cloudRiskSeverity(score)
		title := agree(n, "An Azure Logic App accepts HTTP trigger requests from anywhere", "Azure Logic Apps accept HTTP trigger requests from anywhere")
		entryID := "entry:cloud:azure-logicapp-triggers"
		vulnID := "vuln:cloud:az-logicapp-triggers"
		crownID := "crown:cloud:azure-logicapp-runs"
		step := "One or more Azure Logic App HTTP triggers accept requests from any or broad internet addresses."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			step = fmt.Sprintf("HTTP triggers on %s accept requests from any or broad internet addresses.", names)
		case f.WrongTotal > 0:
			step = fmt.Sprintf("HTTP triggers on %s in Azure accept requests from any or broad internet addresses.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-LOGICAPP-TRIGGERS",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "internet",
			CrownJewel:      "Connected services and automated workflows in Azure",
			Likelihood:      cloudLikelihood(fmt.Sprintf("HTTP triggers on %s are not restricted to specific caller addresses.", names), svc),
			BusinessRisk:    "Anyone on the internet who learns or guesses a trigger address can start the workflow and act on connected systems.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Initial Access", "Execution"},
			MITRETechniques: []string{"T1190", "T1059"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "The internet", Sublabel: "Unrestricted trigger URL", Severity: sev},
				{ID: vulnID, Type: NodeNetwork, Label: "Open Logic App HTTP trigger", Sublabel: cloudNames(f, 2, "workflow", "workflows"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Connected services and automated workflows in Azure", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1190", Label: "Call the public workflow trigger", Evidence: f.Found, Exploitability: 0.80},
				{From: vulnID, To: crownID, TechniqueID: "T1059", Label: "Run workflow actions with its connections", Evidence: fmt.Sprintf("Unrestricted HTTP triggers on %s", names), Exploitability: 0.78},
			},
			Steps: []string{
				step,
				"An attacker obtains a workflow trigger URL from logs, scripts or a leaked message.",
				"Because caller addresses are not restricted, they invoke the workflow directly from the internet and trigger connected actions.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Restrict caller IP addresses on Azure Logic App triggers", "cloud_config", "ISM-1416"),
			},
			DefenderKQL: "AzureDiagnostics\n| where TimeGenerated > ago(7d)\n| where ResourceType =~ \"WORKFLOWS\"\n| extend Workflow = tostring(column_ifexists(\"Resource\", \"\")), Action = tostring(column_ifexists(\"OperationName\", \"\")), Status = tostring(column_ifexists(\"ResultType\", \"\")), Caller = tostring(column_ifexists(\"callerIpAddress_s\", \"\"))\n| summarize Calls=count(), Callers=dcount(Caller) by Workflow, Action, Status",
		})
	}

	if f, ok := failed["AZ-AKS-RBAC"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "AKS cluster", "AKS clusters")
		score := 78
		sev := cloudRiskSeverity(score)
		title := agree(n, "An AKS cluster runs without Kubernetes role-based access control", "AKS clusters run without Kubernetes role-based access control")
		entryID := "entry:cloud:azure-aks-rbac"
		vulnID := "vuln:cloud:az-aks-rbac"
		crownID := "crown:cloud:azure-aks-rbac-cluster"
		step := "Kubernetes role-based access control is turned off on one or more AKS clusters."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			step = fmt.Sprintf("Kubernetes role-based access control is turned off on %s.", names)
		case f.WrongTotal > 0:
			step = fmt.Sprintf("Kubernetes role-based access control is turned off on %s in Azure.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-AKS-RBAC",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "Cluster secrets and workloads in AKS",
			Likelihood:      cloudLikelihood(fmt.Sprintf("Access inside %s is not limited by Kubernetes role-based access control.", names), svc),
			BusinessRisk:    "Any signed-in user or compromised workload inside the cluster can gain far broader permissions than it needs.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Initial Access", "Privilege Escalation"},
			MITRETechniques: []string{"T1078.004", "T1548"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "A cluster user or workload", Sublabel: "Valid cluster access", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Kubernetes RBAC turned off", Sublabel: cloudNames(f, 2, "cluster", "clusters"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Cluster secrets and workloads in AKS", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1078.004", Label: "Authenticate to the cluster API", Evidence: f.Found, Exploitability: 0.80},
				{From: vulnID, To: crownID, TechniqueID: "T1548", Label: "Act across namespaces without role limits", Evidence: fmt.Sprintf("Kubernetes RBAC disabled on %s", names), Exploitability: 0.82},
			},
			Steps: []string{
				step,
				"An attacker signs in with a low-trust account or compromises a workload inside the cluster.",
				"Without role-based access control, they read secrets and manage workloads across the entire cluster.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Enable Kubernetes RBAC on AKS clusters", "cloud_config", "E8-P5 / ISM-1508"),
			},
			DefenderKQL: "AzureDiagnostics\n| where TimeGenerated > ago(7d)\n| where ResourceType =~ \"MANAGEDCLUSTERS\"\n| extend Cluster = tostring(column_ifexists(\"Resource\", \"\")), CategoryName = tostring(column_ifexists(\"Category\", \"\")), Action = tostring(column_ifexists(\"OperationName\", \"\"))\n| summarize Events=count() by Cluster, CategoryName, Action",
		})
	}

	if f, ok := failed["AZ-REDIS-SSL"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "Redis cache", "Redis caches")
		score := 76
		sev := cloudRiskSeverity(score)
		title := agree(n, "An Azure Redis cache leaves unencrypted port 6379 open", "Azure Redis caches leave unencrypted port 6379 open")
		entryID := "entry:cloud:azure-redis-plaintext"
		vulnID := "vuln:cloud:az-redis-plaintext"
		crownID := "crown:cloud:azure-redis-data"
		step := "Unencrypted port 6379 is open on one or more Azure Redis caches."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			step = fmt.Sprintf("Unencrypted port 6379 is open on %s.", names)
		case f.WrongTotal > 0:
			step = fmt.Sprintf("Unencrypted port 6379 is open on %s in Azure.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-REDIS-PLAINTEXT",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "network",
			CrownJewel:      "Cached sessions and application data in Redis",
			Likelihood:      cloudLikelihood(fmt.Sprintf("Plain unencrypted traffic is allowed on port 6379 for %s.", names), svc),
			BusinessRisk:    "Anyone on the network path can capture Redis access keys, user sessions and cached records in plain text.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Credential Access", "Collection"},
			MITRETechniques: []string{"T1557", "T1530"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "A reachable network path", Sublabel: "Unencrypted port 6379", Severity: sev},
				{ID: vulnID, Type: NodeNetwork, Label: "Plaintext Redis port enabled", Sublabel: cloudNames(f, 2, "cache", "caches"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Cached sessions and application data in Redis", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1557", Label: "Intercept unencrypted Redis traffic", Evidence: f.Found, Exploitability: 0.78},
				{From: vulnID, To: crownID, TechniqueID: "T1530", Label: "Read cached sessions and application records", Evidence: fmt.Sprintf("Non-SSL port 6379 open on %s", names), Exploitability: 0.76},
			},
			Steps: []string{
				step,
				"Clients connect over port 6379 and send access keys and cached values without encryption.",
				"An attacker on the network path reads or alters sessions, keys and cached application data.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Close unencrypted port 6379 on Azure Redis caches", "cloud_config", "ISM-1420"),
			},
			DefenderKQL: "AzureDiagnostics\n| where TimeGenerated > ago(7d)\n| where ResourceType =~ \"REDIS\"\n| extend Cache = tostring(column_ifexists(\"Resource\", \"\")), Action = tostring(column_ifexists(\"OperationName\", \"\")), Status = tostring(column_ifexists(\"ResultType\", \"\")), Caller = tostring(column_ifexists(\"callerIpAddress_s\", \"\"))\n| summarize Calls=count(), Callers=dcount(Caller) by Cache, Action, Status",
		})
	}

	if f, ok := failed["AZ-MHSM-PURGE"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "Managed HSM", "Managed HSMs")
		score := 80
		sev := cloudRiskSeverity(score)
		title := agree(n, "An Azure Managed HSM can be wiped permanently right away", "Azure Managed HSMs can be wiped permanently right away")
		entryID := "entry:cloud:azure-mhsm-purge"
		vulnID := "vuln:cloud:az-mhsm-purge"
		crownID := "crown:cloud:azure-mhsm-keys"
		step := "Purge protection is turned off on one or more Azure Managed HSMs."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			step = fmt.Sprintf("Purge protection is turned off on %s.", names)
		case f.WrongTotal > 0:
			step = fmt.Sprintf("Purge protection is turned off on %s in Azure.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-MHSM-PURGE",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "Encryption keys stored in Azure Managed HSMs",
			Likelihood:      cloudLikelihood(fmt.Sprintf("Purge protection is turned off on %s, so deleted keys can be wiped right away.", names), svc),
			BusinessRisk:    "A compromised administrator account can permanently destroy encryption keys and lock your data beyond recovery.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Initial Access", "Impact"},
			MITRETechniques: []string{"T1078.004", "T1486"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "A compromised admin sign-in", Sublabel: "HSM permissions", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Purge protection disabled", Sublabel: cloudNames(f, 2, "HSM", "HSMs"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Encryption keys stored in Azure Managed HSMs", Sublabel: target, Severity: "critical"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1078.004", Label: "Sign in with Managed HSM rights", Evidence: f.Found, Exploitability: 0.82},
				{From: vulnID, To: crownID, TechniqueID: "T1486", Label: "Delete and permanently purge keys", Evidence: fmt.Sprintf("Purge protection disabled on %s", names), Exploitability: 0.84},
			},
			Steps: []string{
				step,
				"An attacker takes over an account that can delete or purge keys in the Managed HSM.",
				"Without purge protection, they permanently destroy the keys right away and make encrypted data unreadable.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Turn on purge protection on Azure Managed HSMs", "cloud_config", "E8-B / ISM-1511"),
			},
			DefenderKQL: "AzureDiagnostics\n| where TimeGenerated > ago(7d)\n| where ResourceType =~ \"MANAGEDHSMS\"\n| extend HSM = tostring(column_ifexists(\"Resource\", \"\")), Action = tostring(column_ifexists(\"OperationName\", \"\")), Status = tostring(column_ifexists(\"ResultType\", \"\")), Caller = tostring(column_ifexists(\"callerIpAddress_s\", \"\"))\n| summarize Calls=count(), Callers=dcount(Caller) by HSM, Action, Status",
		})
	}

	if f, ok := failed["AZ-WEB-REMOTE-DEBUG"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "web app", "web apps")
		score := 76
		sev := cloudRiskSeverity(score)
		title := agree(n, "An Azure web app leaves remote debugging turned on", "Azure web apps leave remote debugging turned on")
		entryID := "entry:cloud:azure-web-debug"
		vulnID := "vuln:cloud:az-web-remote-debug"
		crownID := "crown:cloud:azure-webapps"
		debugStep := "Remote debugging is turned on for one or more Azure web apps."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			debugStep = fmt.Sprintf("Remote debugging is turned on for %s.", names)
		case f.WrongTotal > 0:
			debugStep = fmt.Sprintf("Remote debugging is turned on for %s in Azure.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-WEB-DEBUG",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "internet",
			CrownJewel:      "Web applications and secrets in Azure",
			Likelihood:      cloudLikelihood(fmt.Sprintf("Remote debugging is turned on for %s.", names), svc),
			BusinessRisk:    "Exposed debugging endpoints let attackers inspect running application memory, requests and stored secrets.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Reconnaissance", "Initial Access", "Credential Access"},
			MITRETechniques: []string{"T1595", "T1190", "T1552"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "The internet", Sublabel: "Debugging enabled", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Remote debugging turned on", Sublabel: cloudNames(f, 2, "app", "apps"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Web applications and secrets in Azure", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1595", Label: "Find exposed web app debugging interface", Evidence: f.Found, Exploitability: 0.80},
				{From: vulnID, To: crownID, TechniqueID: "T1552", Label: "Inspect live app memory and secrets", Evidence: fmt.Sprintf("Remote debugging enabled on %s", names), Exploitability: 0.78},
			},
			Steps: []string{
				debugStep,
				"An attacker probes the running web app for exposed debugging endpoints.",
				"With access to the debugger, they inspect memory, active requests and application secrets.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Turn off remote debugging on Azure web apps", "cloud_config", "ISM-1420"),
			},
			DefenderKQL: "AppServiceHTTPLogs\n| where TimeGenerated > ago(7d)\n| where ScStatus in (200, 401, 403)\n| summarize Requests=count(), Callers=dcount(CIp) by CsHost, CsMethod, CsUriStem\n| order by Requests desc",
		})
	}

	if f, ok := failed["AZ-BACKUP-SOFTDELETE"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "backup vault", "backup vaults")
		score := 82
		sev := cloudRiskSeverity(score)
		title := agree(n, "An Azure backup vault has soft delete turned off", "Azure backup vaults have soft delete turned off")
		entryID := "entry:cloud:azure-backup-delete"
		vulnID := "vuln:cloud:az-backup-softdelete"
		crownID := "crown:cloud:azure-backups"
		backupStep := "Soft delete is turned off on one or more Azure Recovery Services vaults."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			backupStep = fmt.Sprintf("Soft delete is turned off on %s.", names)
		case f.WrongTotal > 0:
			backupStep = fmt.Sprintf("Soft delete is turned off on %s in Azure.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-BACKUP-DELETE",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "Azure backup recovery points",
			Likelihood:      cloudLikelihood(fmt.Sprintf("Soft delete is turned off on %s, so deleted recovery points cannot be brought back.", names), svc),
			BusinessRisk:    "An attacker who gains vault access can destroy backups straight away and prevent recovery from ransomware.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Initial Access", "Impact"},
			MITRETechniques: []string{"T1078.004", "T1486"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "A stolen Azure account", Sublabel: target, Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Backup soft delete turned off", Sublabel: cloudNames(f, 2, "vault", "vaults"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Azure backup recovery points", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1078.004", Label: "Sign in with backup management rights", Evidence: f.Found, Exploitability: 0.84},
				{From: vulnID, To: crownID, TechniqueID: "T1486", Label: "Delete backups permanently before encryption", Evidence: fmt.Sprintf("Soft delete is off on %s", names), Exploitability: 0.85},
			},
			Steps: []string{
				backupStep,
				"An attacker signs in with an account that can manage backups or delete vault items.",
				"Because soft delete is off, they permanently remove recovery points so files cannot be restored after ransomware.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Turn on soft delete on Azure Recovery Services vaults", "cloud_config", "E8-RB / ISM-1511"),
			},
			DefenderKQL: "AzureDiagnostics\n| where TimeGenerated > ago(14d)\n| where ResourceType =~ \"VAULTS\"\n| extend Action = tostring(column_ifexists(\"OperationName\", \"\")), Result = tostring(column_ifexists(\"ResultType\", \"\")), Caller = tostring(column_ifexists(\"callerIpAddress_s\", \"\"))\n| where Action has_any (\"Delete\", \"Disable\", \"SoftDelete\")\n| summarize Calls=count(), Callers=dcount(Caller) by Action, Result",
		})
	}

	if f, ok := failed["AZ-BACKUPVAULT-SOFTDELETE"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "Backup vault", "Backup vaults")
		score := 82
		sev := cloudRiskSeverity(score)
		title := agree(n, "An Azure Backup vault has soft delete turned off", "Azure Backup vaults have soft delete turned off")
		entryID := "entry:cloud:azure-backupvault-delete"
		vulnID := "vuln:cloud:az-backupvault-softdelete"
		crownID := "crown:cloud:azure-backupvault-points"
		backupStep := "Soft delete is turned off on one or more Azure Backup vaults."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			backupStep = fmt.Sprintf("Soft delete is turned off on %s.", names)
		case f.WrongTotal > 0:
			backupStep = fmt.Sprintf("Soft delete is turned off on %s in Azure.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-BACKUPVAULT-DELETE",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "Azure Backup vault recovery points",
			Likelihood:      cloudLikelihood(fmt.Sprintf("Soft delete is turned off on %s, so deleted recovery points cannot be brought back.", names), svc),
			BusinessRisk:    "An attacker who gains vault access can destroy backups straight away and prevent recovery from ransomware.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Initial Access", "Impact"},
			MITRETechniques: []string{"T1078.004", "T1486"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "A stolen Azure account", Sublabel: target, Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Backup soft delete turned off", Sublabel: cloudNames(f, 2, "vault", "vaults"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Azure Backup vault recovery points", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1078.004", Label: "Sign in with backup management rights", Evidence: f.Found, Exploitability: 0.84},
				{From: vulnID, To: crownID, TechniqueID: "T1486", Label: "Delete backups permanently before encryption", Evidence: fmt.Sprintf("Soft delete is off on %s", names), Exploitability: 0.85},
			},
			Steps: []string{
				backupStep,
				"An attacker signs in with an account that can manage backups or delete vault items.",
				"Because soft delete is off, they permanently remove recovery points so data cannot be restored after ransomware.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Turn on soft delete on Azure Backup vaults", "cloud_config", "E8-RB / ISM-1511"),
			},
			DefenderKQL: "AzureDiagnostics\n| where TimeGenerated > ago(14d)\n| where ResourceType =~ \"BACKUPVAULTS\"\n| extend Action = tostring(column_ifexists(\"OperationName\", \"\")), Result = tostring(column_ifexists(\"ResultType\", \"\")), Caller = tostring(column_ifexists(\"callerIpAddress_s\", \"\"))\n| where Action has_any (\"Delete\", \"Disable\", \"SoftDelete\")\n| summarize Calls=count(), Callers=dcount(Caller) by Action, Result",
		})
	}

	if f, ok := failed["AZ-APPGW-WAF"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "application gateway", "application gateways")
		score := 78
		sev := cloudRiskSeverity(score)
		title := agree(n, "An Azure Application Gateway lacks blocking firewall rules", "Azure Application Gateways lack blocking firewall rules")
		entryID := "entry:cloud:azure-appgw-waf"
		vulnID := "vuln:cloud:az-appgw-waf"
		crownID := "crown:cloud:azure-appgw-apps"
		wafStep := "One or more Azure Application Gateways do not run a Web Application Firewall in Prevention mode."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			wafStep = fmt.Sprintf("The Web Application Firewall on %s is missing, disabled or only logging.", names)
		case f.WrongTotal > 0:
			wafStep = fmt.Sprintf("The Web Application Firewall on %s in Azure is missing, disabled or only logging.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-APPGW-WAF",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "internet",
			CrownJewel:      "Web applications behind Azure Application Gateway",
			Likelihood:      cloudLikelihood(fmt.Sprintf("Traffic through %s is not blocked by a Web Application Firewall in Prevention mode.", names), svc),
			BusinessRisk:    "Common web attacks pass straight through to backend applications without being stopped.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Reconnaissance", "Initial Access"},
			MITRETechniques: []string{"T1595", "T1190"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "The internet", Sublabel: target, Severity: sev},
				{ID: vulnID, Type: NodeNetwork, Label: "Web Application Firewall not blocking", Sublabel: cloudNames(f, 2, "gateway", "gateways"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Web applications behind Azure Application Gateway", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1595", Label: "Send probes for common web flaws", Evidence: f.Found, Exploitability: 0.84},
				{From: vulnID, To: crownID, TechniqueID: "T1190", Label: "Reach backend applications unfiltered", Evidence: fmt.Sprintf("Unfiltered traffic through %s", names), Exploitability: 0.80},
			},
			Steps: []string{
				wafStep,
				"An attacker sends common web attack requests to the public Application Gateway address.",
				"Because Prevention mode is not active, those requests reach backend applications unfiltered.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Turn on Web Application Firewall in Prevention mode on Azure Application Gateways", "perimeter_firewall", "ISM-1416"),
			},
			DefenderKQL: "AzureDiagnostics\n| where TimeGenerated > ago(7d)\n| where ResourceType =~ \"APPLICATIONGATEWAYS\" and Category =~ \"ApplicationGatewayFirewallLog\"\n| extend Rule = tostring(column_ifexists(\"ruleId_s\", \"\")), Action = tostring(column_ifexists(\"action_s\", \"\")), Caller = tostring(column_ifexists(\"clientIp_s\", \"\"))\n| where Action =~ \"Matched\"\n| summarize Matches=count(), Callers=dcount(Caller) by Rule, Action",
		})
	}

	if f, ok := failed["AZ-FRONTDOOR-WAF"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "Front Door WAF policy", "Front Door WAF policies")
		score := 78
		sev := cloudRiskSeverity(score)
		title := agree(n, "An Azure Front Door WAF policy lacks blocking rules", "Azure Front Door WAF policies lack blocking rules")
		entryID := "entry:cloud:azure-frontdoor-waf"
		vulnID := "vuln:cloud:az-frontdoor-waf"
		crownID := "crown:cloud:azure-frontdoor-apps"
		fdStep := "One or more Azure Front Door WAF policies are disabled or only logging."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			fdStep = fmt.Sprintf("The Front Door WAF policy %s is disabled or only logging.", names)
		case f.WrongTotal > 0:
			fdStep = fmt.Sprintf("The Front Door WAF configuration on %s in Azure is disabled or only logging.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-FRONTDOOR-WAF",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "internet",
			CrownJewel:      "Web applications behind Azure Front Door",
			Likelihood:      cloudLikelihood(fmt.Sprintf("Traffic checked by %s is not blocked in Prevention mode.", names), svc),
			BusinessRisk:    "Common web attacks pass straight through to backend origins without being stopped.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Reconnaissance", "Initial Access"},
			MITRETechniques: []string{"T1595", "T1190"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "The internet", Sublabel: target, Severity: sev},
				{ID: vulnID, Type: NodeNetwork, Label: "Front Door WAF not blocking", Sublabel: cloudNames(f, 2, "policy", "policies"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Web applications behind Azure Front Door", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1595", Label: "Send probes for common web flaws", Evidence: f.Found, Exploitability: 0.84},
				{From: vulnID, To: crownID, TechniqueID: "T1190", Label: "Reach backend origins unfiltered", Evidence: fmt.Sprintf("Unfiltered traffic through %s", names), Exploitability: 0.80},
			},
			Steps: []string{
				fdStep,
				"An attacker sends common web attack requests to the public Azure Front Door endpoint.",
				"Because Prevention mode is not active, those requests reach backend origins unfiltered.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Turn on Front Door Web Application Firewall in Prevention mode", "perimeter_firewall", "ISM-1416"),
			},
			DefenderKQL: "AzureDiagnostics\n| where TimeGenerated > ago(7d)\n| where Category =~ \"FrontdoorWebApplicationFirewallLog\"\n| extend Action = tostring(column_ifexists(\"action_s\", \"\")), Rule = tostring(column_ifexists(\"ruleName_s\", \"\")), Caller = tostring(column_ifexists(\"clientIP_s\", \"\"))\n| where Action =~ \"Matched\"\n| summarize Matches=count(), Callers=dcount(Caller) by Rule, Action",
		})
	}

	if f, ok := failed["AZ-ACCESS-APPS"]; ok {
		n := cloudCount(f)
		subs := cloudNames(f, 3, "subscription", "subscriptions")
		score := 88
		sev := cloudRiskSeverity(score)
		title := agree(n, "An app owns an Azure subscription without MFA", "Apps own Azure subscriptions without MFA")
		entryID := "entry:cloud:azure-owner-app"
		idID := "identity:cloud:az-owner-app"
		crownID := "crown:cloud:azure-subscriptions"
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-OWNER-APP",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "Azure subscriptions",
			Likelihood:      cloudLikelihood(fmt.Sprintf("At least one app holds the Owner role on %s, and apps cannot use MFA.", subs), svc),
			BusinessRisk:    "Anyone with the app credential controls the entire subscription.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Credential Access", "Initial Access", "Privilege Escalation"},
			MITRETechniques: []string{"T1552", "T1078.004", "T1098"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "A stolen app credential", Sublabel: "Bypasses MFA", Severity: sev},
				{ID: idID, Type: NodeIdentity, Label: "App with Owner role", Sublabel: subs, Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Azure subscriptions", Sublabel: target, Severity: "critical"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: idID, TechniqueID: "T1552", Label: "Use leaked app credential", Evidence: f.Found, Exploitability: 0.90},
				{From: idID, To: crownID, TechniqueID: "T1098", Label: "Manage roles and resources across the subscription", Evidence: fmt.Sprintf("Owner role held by an app on %s", subs), Exploitability: 0.93},
			},
			Steps: []string{
				fmt.Sprintf("An app principal holds the Owner role on %s.", subs),
				"An attacker steals the app secret or certificate and signs in with no MFA prompt or device check.",
				"Because the app holds the Owner role, they can take full control of the subscription.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Replace the Owner role on Azure apps with least-privilege access", "cloud_config", "E8-P5 / ISM-1508"),
			},
			DefenderKQL: "AuditLogs\n| where TimeGenerated > ago(14d)\n| where OperationName has_any (\"Add app role assignment\", \"Add service principal\", \"Certificates and secrets\", \"Add owner to application\")\n| project TimeGenerated, OperationName, InitiatedBy, TargetResources, Result",
		})
	}

	if f, ok := failed["AZ-REDIS-AUTH"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "Redis cache", "Redis caches")
		score := 76
		sev := cloudRiskSeverity(score)
		title := agree(n, "An Azure Redis cache allows shared access key sign-in", "Azure Redis caches allow shared access key sign-in")
		entryID := "entry:cloud:azure-redis-auth"
		vulnID := "vuln:cloud:az-redis-auth"
		crownID := "crown:cloud:azure-redis-data"
		step := "One or more Azure Redis caches allow shared access key authentication."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			step = fmt.Sprintf("Shared access key authentication is enabled on %s.", names)
		case f.WrongTotal > 0:
			step = fmt.Sprintf("Shared access key authentication is enabled on %s in Azure.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-REDIS-AUTH",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "Cached sessions, tokens and application data in Redis",
			Likelihood:      cloudLikelihood(fmt.Sprintf("Shared access keys still unlock %s outside Microsoft Entra ID.", names), svc),
			BusinessRisk:    "A leaked Redis access key gives broad read and write access without expiry, MFA or per-identity audit trails.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Credential Access", "Collection"},
			MITRETechniques: []string{"T1552", "T1530"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "A leaked Redis access key", Sublabel: "Bypasses Entra ID", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Shared access keys enabled", Sublabel: cloudNames(f, 2, "cache", "caches"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Cached sessions, tokens and application data in Redis", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1552", Label: "Authenticate with a shared access key", Evidence: f.Found, Exploitability: 0.80},
				{From: vulnID, To: crownID, TechniqueID: "T1530", Label: "Read or tamper with cached sessions and data", Evidence: fmt.Sprintf("Shared access keys enabled on %s", names), Exploitability: 0.78},
			},
			Steps: []string{
				step,
				"An attacker obtains a cache access key from code, logs or application settings.",
				"Because shared keys bypass Microsoft Entra ID, they read or alter cached sessions and tokens until the key is rotated.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Disable shared access key authentication on Azure Redis caches", "cloud_config", "E8-P5 / ISM-1508"),
			},
			DefenderKQL: "AzureActivity\n| where TimeGenerated > ago(14d)\n| where OperationNameValue has \"Microsoft.Cache/Redis/listKeys\"\n| project TimeGenerated, OperationNameValue, ActivityStatusValue, Caller, CallerIpAddress, ResourceGroup, SubscriptionId",
		})
	}

	if f, ok := failed["AZ-STORAGE-SAS-POLICY"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "storage account", "storage accounts")
		score := 78
		sev := cloudRiskSeverity(score)
		title := agree(n, "An Azure storage account allows long-lived shared access links", "Azure storage accounts allow long-lived shared access links")
		entryID := "entry:cloud:azure-storage-sas"
		vulnID := "vuln:cloud:az-storage-sas"
		crownID := "crown:cloud:azure-storage-sas-data"
		step := "One or more Azure storage accounts allow shared access signatures without a 7-day expiration policy."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			step = fmt.Sprintf("No 7-day SAS expiration policy is enforced on %s.", names)
		case f.WrongTotal > 0:
			step = fmt.Sprintf("No 7-day SAS expiration policy is enforced on %s in Azure.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-STORAGE-SAS",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "internet",
			CrownJewel:      "Blobs, files and backups in Azure Storage",
			Likelihood:      cloudLikelihood(fmt.Sprintf("Shared keys remain enabled without a short SAS expiration policy on %s.", names), svc),
			BusinessRisk:    "A leaked shared access signature can let outsiders read or alter stored files for months or years without signing in.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Credential Access", "Collection"},
			MITRETechniques: []string{"T1528", "T1530"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "A leaked shared access link", Sublabel: "Long-lived token", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "No 7-day SAS expiration policy", Sublabel: cloudNames(f, 2, "account", "accounts"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Blobs, files and backups in Azure Storage", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1528", Label: "Replay a long-lived SAS token", Evidence: f.Found, Exploitability: 0.82},
				{From: vulnID, To: crownID, TechniqueID: "T1530", Label: "Download or alter stored blobs and files", Evidence: fmt.Sprintf("Unrestricted SAS lifetime on %s", names), Exploitability: 0.80},
			},
			Steps: []string{
				step,
				"A shared access link leaks through logs, source code, emails or client applications.",
				"Because no short expiry caps the link, an attacker uses it from outside the organisation to read or modify stored data.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Enforce a 7-day SAS expiration policy or disable shared keys on Azure storage accounts", "cloud_config", "E8-P5 / ISM-1508"),
			},
			DefenderKQL: "AzureActivity\n| where TimeGenerated > ago(14d)\n| where OperationNameValue has_any (\"listAccountSas\", \"listServiceSas\", \"listKeys\")\n| project TimeGenerated, OperationNameValue, ActivityStatusValue, Caller, CallerIpAddress, ResourceGroup, SubscriptionId",
		})
	}

	if f, ok := failed["AZ-SQL-OUTBOUND"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "SQL server", "SQL servers")
		score := 74
		sev := cloudRiskSeverity(score)
		title := agree(n, "An Azure SQL server allows unrestricted outbound connections", "Azure SQL servers allow unrestricted outbound connections")
		entryID := "entry:cloud:azure-sql-outbound"
		vulnID := "vuln:cloud:az-sql-outbound"
		crownID := "crown:cloud:azure-sql-data"
		step := "One or more Azure SQL servers do not restrict outbound network access."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			step = fmt.Sprintf("Outbound network access is unrestricted on %s.", names)
		case f.WrongTotal > 0:
			step = fmt.Sprintf("Outbound network access is unrestricted on %s in Azure.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-SQL-OUTBOUND",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "Azure SQL databases and exported records",
			Likelihood:      cloudLikelihood(fmt.Sprintf("Outbound firewall restrictions are disabled on %s.", names), svc),
			BusinessRisk:    "An attacker with database access can send records directly to any external destination without an approved outbound rule.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Initial Access", "Collection"},
			MITRETechniques: []string{"T1078.004", "T1530"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "A compromised SQL login", Sublabel: "Database access", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Outbound firewall unrestricted", Sublabel: cloudNames(f, 2, "server", "servers"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Azure SQL databases and exported records", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1078.004", Label: "Access the SQL server with valid credentials", Evidence: f.Found, Exploitability: 0.78},
				{From: vulnID, To: crownID, TechniqueID: "T1530", Label: "Send database records to external hosts", Evidence: fmt.Sprintf("Outbound restrictions disabled on %s", names), Exploitability: 0.76},
			},
			Steps: []string{
				step,
				"An attacker uses compromised credentials or SQL permissions to run queries against the database.",
				"With no outbound allow-list, the server can send data to arbitrary external endpoints outside your control.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Enable outbound network restrictions on Azure SQL servers", "perimeter_firewall", "ISM-1416"),
			},
			DefenderKQL: "AzureActivity\n| where TimeGenerated > ago(14d)\n| where OperationNameValue has \"Microsoft.Sql/servers/outboundFirewallRules\"\n| project TimeGenerated, OperationNameValue, ActivityStatusValue, Caller, CallerIpAddress, ResourceGroup, SubscriptionId",
		})
	}

	if f, ok := failed["AZ-AKS-LOCAL-ACCOUNTS"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "AKS cluster", "AKS clusters")
		score := 78
		sev := cloudRiskSeverity(score)
		title := agree(n, "An AKS cluster leaves local admin accounts enabled", "AKS clusters leave local admin accounts enabled")
		entryID := "entry:cloud:azure-aks-local"
		vulnID := "vuln:cloud:az-aks-local"
		crownID := "crown:cloud:azure-aks-local-admin"
		step := "One or more AKS clusters leave local cluster administrator accounts enabled."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			step = fmt.Sprintf("Local cluster administrator accounts remain enabled on %s.", names)
		case f.WrongTotal > 0:
			step = fmt.Sprintf("Local cluster administrator accounts remain enabled on %s in Azure.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-AKS-LOCAL-ACCOUNTS",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "Cluster administrator control and workloads in AKS",
			Likelihood:      cloudLikelihood(fmt.Sprintf("Local administrator credentials can be fetched outside Entra ID RBAC on %s.", names), svc),
			BusinessRisk:    "A shared cluster admin kubeconfig bypasses Entra ID MFA, Conditional Access and per-user audit trails across every namespace.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Initial Access", "Persistence"},
			MITRETechniques: []string{"T1078.004", "T1098"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "A stolen local admin kubeconfig", Sublabel: "Bypasses Entra ID", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Local AKS admin enabled", Sublabel: cloudNames(f, 2, "cluster", "clusters"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Cluster administrator control and workloads in AKS", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1078.004", Label: "Authenticate with local cluster admin credentials", Evidence: f.Found, Exploitability: 0.82},
				{From: vulnID, To: crownID, TechniqueID: "T1098", Label: "Control cluster workloads and secrets", Evidence: fmt.Sprintf("Local admin accounts enabled on %s", names), Exploitability: 0.80},
			},
			Steps: []string{
				step,
				"An attacker retrieves or steals a static cluster administrator certificate from a developer machine or build pipeline.",
				"Because local accounts bypass Entra ID RBAC and Conditional Access, they gain unrestricted access to the cluster.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Disable local admin accounts on AKS clusters", "cloud_config", "E8-P5 / ISM-1508"),
			},
			DefenderKQL: "AzureActivity\n| where TimeGenerated > ago(14d)\n| where OperationNameValue has \"Microsoft.ContainerService/managedClusters/listClusterAdminCredential\"\n| project TimeGenerated, OperationNameValue, ActivityStatusValue, Caller, CallerIpAddress, ResourceGroup, SubscriptionId",
		})
	}

	if f, ok := failed["AZ-REGISTRY-ADMIN"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "container registry", "container registries")
		score := 76
		sev := cloudRiskSeverity(score)
		title := agree(n, "An Azure container registry leaves its shared admin user enabled", "Azure container registries leave shared admin users enabled")
		entryID := "entry:cloud:azure-acr-admin"
		vulnID := "vuln:cloud:az-acr-admin"
		crownID := "crown:cloud:azure-acr-images"
		step := "One or more Azure container registries have the shared administrator user turned on."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			step = fmt.Sprintf("The shared administrator user is enabled on %s.", names)
		case f.WrongTotal > 0:
			step = fmt.Sprintf("The shared administrator user is enabled on %s in Azure.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-REGISTRY-ADMIN",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "Private container images and deployment pipelines",
			Likelihood:      cloudLikelihood(fmt.Sprintf("Shared administrator credentials work against %s without Entra ID identities.", names), svc),
			BusinessRisk:    "A leaked admin password lets an attacker download proprietary images or push tampered images into production deployments.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Credential Access", "Persistence"},
			MITRETechniques: []string{"T1552", "T1098"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "A leaked registry admin password", Sublabel: "Shared credential", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Shared registry admin enabled", Sublabel: cloudNames(f, 2, "registry", "registries"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Private container images and deployment pipelines", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1552", Label: "Sign in with the shared admin password", Evidence: f.Found, Exploitability: 0.80},
				{From: vulnID, To: crownID, TechniqueID: "T1098", Label: "Pull secrets or push altered container images", Evidence: fmt.Sprintf("Shared admin enabled on %s", names), Exploitability: 0.78},
			},
			Steps: []string{
				step,
				"An attacker extracts the shared administrator password from build variables, scripts or logs.",
				"They sign in without Entra ID attribution to download private images or push malicious code into deployed workloads.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Disable the shared administrator user on Azure container registries", "cloud_config", "E8-P5 / ISM-1508"),
			},
			DefenderKQL: "AzureActivity\n| where TimeGenerated > ago(14d)\n| where OperationNameValue has \"Microsoft.ContainerRegistry/registries/listCredentials\"\n| project TimeGenerated, OperationNameValue, ActivityStatusValue, Caller, CallerIpAddress, ResourceGroup, SubscriptionId",
		})
	}

	if f, ok := failed["AZ-STORAGE-SFTP"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "storage account", "storage accounts")
		score := 74
		sev := cloudRiskSeverity(score)
		title := agree(n, "An Azure storage account allows SFTP or local user sign-in", "Azure storage accounts allow SFTP or local user sign-in")
		entryID := "entry:cloud:azure-storage-sftp"
		vulnID := "vuln:cloud:az-storage-sftp"
		crownID := "crown:cloud:azure-storage-sftp-data"
		step := "One or more Azure storage accounts allow SFTP or local user authentication."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			step = fmt.Sprintf("SFTP or local user sign-in is enabled on %s.", names)
		case f.WrongTotal > 0:
			step = fmt.Sprintf("SFTP or local user sign-in is enabled on %s in Azure.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-STORAGE-SFTP",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "internet",
			CrownJewel:      "Files and records stored in Azure Storage",
			Likelihood:      cloudLikelihood(fmt.Sprintf("Local SFTP credentials bypass Entra ID MFA and Conditional Access on %s.", names), svc),
			BusinessRisk:    "Attackers can target local user passwords or stolen SSH keys over SFTP to read or alter stored files without Entra ID checks.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Credential Access", "Collection"},
			MITRETechniques: []string{"T1110", "T1530"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "An external SFTP connection", Sublabel: "Local credentials", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "SFTP or local users enabled", Sublabel: cloudNames(f, 2, "account", "accounts"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Files and records stored in Azure Storage", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1110", Label: "Guess or replay local SFTP credentials", Evidence: f.Found, Exploitability: 0.78},
				{From: vulnID, To: crownID, TechniqueID: "T1530", Label: "Download or modify files over SFTP", Evidence: fmt.Sprintf("SFTP or local users enabled on %s", names), Exploitability: 0.76},
			},
			Steps: []string{
				step,
				"An attacker targets local SFTP usernames, passwords or leaked SSH keys directly against the storage endpoint.",
				"Because local accounts bypass Entra ID MFA and Conditional Access, they copy or modify stored files.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Disable SFTP and local user accounts on Azure storage accounts", "cloud_config", "E8-P5 / ISM-1508"),
			},
			DefenderKQL: "AzureActivity\n| where TimeGenerated > ago(14d)\n| where OperationNameValue has \"Microsoft.Storage/storageAccounts/localUsers\"\n| project TimeGenerated, OperationNameValue, ActivityStatusValue, Caller, CallerIpAddress, ResourceGroup, SubscriptionId",
		})
	}

	if f, ok := failed["AZ-FIREWALL-THREATINTEL"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "Azure Firewall", "Azure Firewalls")
		score := 72
		sev := cloudRiskSeverity(score)
		title := agree(n, "An Azure Firewall does not block known malicious traffic", "Azure Firewalls do not block known malicious traffic")
		entryID := "entry:cloud:azure-fw-threatintel"
		vulnID := "vuln:cloud:az-fw-threatintel"
		crownID := "crown:cloud:azure-fw-workloads"
		step := "One or more Azure Firewalls do not set Threat Intelligence mode to Deny."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			step = fmt.Sprintf("Threat Intelligence mode is not set to Deny on %s.", names)
		case f.WrongTotal > 0:
			step = fmt.Sprintf("Threat Intelligence mode is not set to Deny on %s in Azure.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-FIREWALL-THREATINTEL",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "network",
			CrownJewel:      "Internal networks and workloads behind Azure Firewall",
			Likelihood:      cloudLikelihood(fmt.Sprintf("Known malicious IP addresses and domains are not blocked automatically by %s.", names), svc),
			BusinessRisk:    "Traffic to and from known command-and-control hosts passes through instead of being stopped at the perimeter.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Initial Access", "Discovery"},
			MITRETechniques: []string{"T1190", "T1046"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "Known malicious hosts", Sublabel: "Unblocked traffic", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Threat Intelligence not denying", Sublabel: cloudNames(f, 2, "firewall", "firewalls"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Internal networks and workloads behind Azure Firewall", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1190", Label: "Send traffic through alert-only firewall", Evidence: f.Found, Exploitability: 0.76},
				{From: vulnID, To: crownID, TechniqueID: "T1046", Label: "Reach internal networks and services", Evidence: fmt.Sprintf("Threat Intelligence not denying on %s", names), Exploitability: 0.74},
			},
			Steps: []string{
				step,
				"Compromised hosts or external scanners communicate with known malicious addresses through the firewall.",
				"Because Threat Intelligence is not set to Deny, traffic passes into or out of internal networks.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Set Azure Firewall Threat Intelligence mode to Deny", "perimeter_firewall", "ISM-1416"),
			},
			DefenderKQL: "AzureDiagnostics\n| where TimeGenerated > ago(14d)\n| where Category has_any (\"AzureFirewallThreatIntelLog\", \"AZFWThreatIntel\")\n| extend Action = tostring(column_ifexists(\"Action_s\", \"\")), Destination = tostring(column_ifexists(\"DestinationIp_s\", \"\")), Source = tostring(column_ifexists(\"SourceIp_s\", \"\"))\n| summarize Events=count(), Sources=dcount(Source) by Action, Destination",
		})
	}

	if f, ok := failed["AZ-SQL-ENTRA"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "SQL server", "SQL servers")
		score := 78
		sev := cloudRiskSeverity(score)
		title := agree(n, "An Azure SQL server accepts local passwords without Entra ID", "Azure SQL servers accept local passwords without Entra ID")
		entryID := "entry:cloud:azure-sql-entra"
		vulnID := "vuln:cloud:az-sql-entra"
		crownID := "crown:cloud:azure-sql-entra-data"
		step := "One or more Azure SQL servers allow SQL password authentication instead of Entra ID only."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			step = fmt.Sprintf("Local SQL password authentication is enabled on %s.", names)
		case f.WrongTotal > 0:
			step = fmt.Sprintf("Local SQL password authentication is enabled on %s in Azure.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-SQL-ENTRA",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "Azure SQL databases and stored records",
			Likelihood:      cloudLikelihood(fmt.Sprintf("Local SQL passwords bypass Entra ID MFA and Conditional Access on %s.", names), svc),
			BusinessRisk:    "A leaked or guessed SQL password gives direct database access with no MFA, no Conditional Access and no central offboarding.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Initial Access", "Collection"},
			MITRETechniques: []string{"T1078.004", "T1530"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "A leaked SQL password", Sublabel: "Bypasses Entra ID", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "SQL password sign-in allowed", Sublabel: cloudNames(f, 2, "server", "servers"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Azure SQL databases and stored records", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1078.004", Label: "Sign in with a local SQL password", Evidence: f.Found, Exploitability: 0.82},
				{From: vulnID, To: crownID, TechniqueID: "T1530", Label: "Query or export database records", Evidence: fmt.Sprintf("Password authentication enabled on %s", names), Exploitability: 0.80},
			},
			Steps: []string{
				step,
				"An attacker steals or guesses a SQL login password from application settings, source code or backups.",
				"They sign in directly without an Entra ID MFA check and read or alter stored database records.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Require Microsoft Entra ID-only authentication on Azure SQL servers", "cloud_config", "E8-MFA / ISM-1508"),
			},
			DefenderKQL: "AzureDiagnostics\n| where TimeGenerated > ago(14d)\n| where ResourceType =~ \"SERVERS\" and Category =~ \"SQLSecurityAuditEvents\"\n| extend Server = tostring(column_ifexists(\"server_instance_name_s\", \"\")), Principal = tostring(column_ifexists(\"server_principal_name_s\", \"\")), ClientIP = tostring(column_ifexists(\"client_ip_s\", \"\")), Action = tostring(column_ifexists(\"action_name_s\", \"\"))\n| summarize Events=count(), Callers=dcount(ClientIP) by Server, Principal, Action",
		})
	}

	if f, ok := failed["AZ-PG-ENTRA-ONLY"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "PostgreSQL server", "PostgreSQL servers")
		score := 76
		sev := cloudRiskSeverity(score)
		title := agree(n, "An Azure PostgreSQL server allows password sign-in without Entra ID", "Azure PostgreSQL servers allow password sign-in without Entra ID")
		entryID := "entry:cloud:azure-pg-entra"
		vulnID := "vuln:cloud:az-pg-entra"
		crownID := "crown:cloud:azure-pg-data"
		step := "One or more Azure PostgreSQL flexible servers allow local password authentication."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			step = fmt.Sprintf("Local password authentication is enabled on %s.", names)
		case f.WrongTotal > 0:
			step = fmt.Sprintf("Local password authentication is enabled on %s in Azure.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-PG-ENTRA",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "PostgreSQL databases and application records",
			Likelihood:      cloudLikelihood(fmt.Sprintf("Local database passwords bypass Entra ID MFA on %s.", names), svc),
			BusinessRisk:    "A leaked PostgreSQL password works until rotated, bypassing Entra ID MFA, Conditional Access and central offboarding.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Initial Access", "Collection"},
			MITRETechniques: []string{"T1078.004", "T1530"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "A leaked PostgreSQL password", Sublabel: "Bypasses Entra ID", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Password sign-in allowed", Sublabel: cloudNames(f, 2, "server", "servers"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "PostgreSQL databases and application records", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1078.004", Label: "Sign in with a local database password", Evidence: f.Found, Exploitability: 0.80},
				{From: vulnID, To: crownID, TechniqueID: "T1530", Label: "Query or export database records", Evidence: fmt.Sprintf("Password authentication enabled on %s", names), Exploitability: 0.78},
			},
			Steps: []string{
				step,
				"An attacker obtains a local PostgreSQL password from configuration files, logs or application settings.",
				"They connect directly without Entra ID MFA and read or alter stored database records.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Require Microsoft Entra ID-only authentication on Azure PostgreSQL servers", "cloud_config", "E8-MFA / ISM-1508"),
			},
			DefenderKQL: "AzureDiagnostics\n| where TimeGenerated > ago(14d)\n| where ResourceType =~ \"FLEXIBLESERVERS\" and Category =~ \"PostgreSQLLogs\"\n| extend Server = tostring(column_ifexists(\"Resource\", \"\")), Message = tostring(column_ifexists(\"Message\", \"\"))\n| where Message has_any (\"authentication failed\", \"connection authorized\")\n| summarize Events=count() by Server",
		})
	}

	if f, ok := failed["AZ-COSMOS-KEYS"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "Cosmos DB account", "Cosmos DB accounts")
		score := 78
		sev := cloudRiskSeverity(score)
		title := agree(n, "An Azure Cosmos DB account allows master key sign-in", "Azure Cosmos DB accounts allow master key sign-in")
		entryID := "entry:cloud:azure-cosmos-keys"
		vulnID := "vuln:cloud:az-cosmos-keys"
		crownID := "crown:cloud:azure-cosmos-records"
		step := "One or more Azure Cosmos DB accounts allow local master key authentication."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			step = fmt.Sprintf("Local master keys remain enabled on %s.", names)
		case f.WrongTotal > 0:
			step = fmt.Sprintf("Local master keys remain enabled on %s in Azure.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-COSMOS-KEYS",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "Cosmos DB documents and application data",
			Likelihood:      cloudLikelihood(fmt.Sprintf("Master keys grant broad access outside Entra ID RBAC on %s.", names), svc),
			BusinessRisk:    "A leaked Cosmos DB master key gives full data-plane access with no MFA, expiry or per-user attribution until rotated.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Credential Access", "Collection"},
			MITRETechniques: []string{"T1552", "T1530"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "A leaked Cosmos DB master key", Sublabel: "Bypasses Entra ID", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Local master keys enabled", Sublabel: cloudNames(f, 2, "account", "accounts"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Cosmos DB documents and application data", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1552", Label: "Authenticate with a leaked master key", Evidence: f.Found, Exploitability: 0.82},
				{From: vulnID, To: crownID, TechniqueID: "T1530", Label: "Read or alter documents across containers", Evidence: fmt.Sprintf("Master keys enabled on %s", names), Exploitability: 0.80},
			},
			Steps: []string{
				step,
				"An attacker copies a Cosmos DB master key from code, build logs or an application setting.",
				"Because local keys bypass Entra ID RBAC, they read, modify or delete documents across the database account.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Disable local master keys on Azure Cosmos DB accounts", "cloud_config", "E8-P5 / ISM-1508"),
			},
			DefenderKQL: "AzureActivity\n| where TimeGenerated > ago(14d)\n| where OperationNameValue has \"Microsoft.DocumentDB/databaseAccounts/listKeys\"\n| project TimeGenerated, OperationNameValue, ActivityStatusValue, Caller, CallerIpAddress, ResourceGroup, SubscriptionId",
		})
	}

	if f, ok := failed["AZ-VAULT-RBAC"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "Key Vault", "Key Vaults")
		score := 74
		sev := cloudRiskSeverity(score)
		title := agree(n, "An Azure Key Vault uses legacy access policies instead of Azure RBAC", "Azure Key Vaults use legacy access policies instead of Azure RBAC")
		entryID := "entry:cloud:azure-vault-rbac"
		vulnID := "vuln:cloud:az-vault-rbac"
		crownID := "crown:cloud:azure-vault-secrets"
		step := "One or more Azure Key Vaults use legacy vault access policies rather than Azure RBAC."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			step = fmt.Sprintf("Legacy access policies are used instead of Azure RBAC on %s.", names)
		case f.WrongTotal > 0:
			step = fmt.Sprintf("Legacy access policies are used instead of Azure RBAC on %s in Azure.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-VAULT-RBAC",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "Secrets, keys and certificates in Azure Key Vault",
			Likelihood:      cloudLikelihood(fmt.Sprintf("Access on %s is managed outside central Azure RBAC and PIM reviews.", names), svc),
			BusinessRisk:    "Broad vault-wide legacy access policies bypass per-secret permissions, PIM approval workflows and central role reviews.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Persistence", "Credential Access"},
			MITRETechniques: []string{"T1098", "T1552"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "An over-privileged vault policy", Sublabel: "Bypasses Azure RBAC", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Legacy Key Vault policies", Sublabel: cloudNames(f, 2, "vault", "vaults"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Secrets, keys and certificates in Azure Key Vault", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1098", Label: "Grant or abuse broad vault-level policy", Evidence: f.Found, Exploitability: 0.78},
				{From: vulnID, To: crownID, TechniqueID: "T1552", Label: "Read secrets, signing keys and certificates", Evidence: fmt.Sprintf("Legacy access policies on %s", names), Exploitability: 0.76},
			},
			Steps: []string{
				step,
				"Permissions are granted across the entire vault without per-secret scoping, PIM approval or central Azure RBAC reviews.",
				"An attacker with a compromised policy holder or vault write permission retrieves secrets, keys and certificates.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Switch Azure Key Vaults from legacy access policies to Azure RBAC", "cloud_config", "E8-P5 / ISM-1508"),
			},
			DefenderKQL: "AzureActivity\n| where TimeGenerated > ago(14d)\n| where OperationNameValue has \"Microsoft.KeyVault/vaults/write\"\n| project TimeGenerated, OperationNameValue, ActivityStatusValue, Caller, CallerIpAddress, ResourceGroup, SubscriptionId",
		})
	}

	if f, ok := failed["AZ-OSSDB-FIREWALL"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "firewall rule", "firewall rules")
		score := 90
		sev := cloudRiskSeverity(score)
		title := agree(n, "A PostgreSQL or MySQL firewall rule opens a database to the internet", "PostgreSQL or MySQL firewall rules open databases to the internet")
		entryID := "entry:cloud:azure-ossdb-fw"
		vulnID := "vuln:cloud:az-ossdb-fw"
		crownID := "crown:cloud:azure-ossdb-data"
		step := "One or more PostgreSQL or MySQL flexible server firewall rules allow 0.0.0.0 (all Azure services) or the entire internet."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			step = fmt.Sprintf("Broad firewall rules allow external access through %s.", names)
		case f.WrongTotal > 0:
			step = fmt.Sprintf("Broad firewall rules allow external access through %s in Azure.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-OSSDB-FIREWALL",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "internet",
			CrownJewel:      "PostgreSQL and MySQL databases in Azure",
			Likelihood:      cloudLikelihood(fmt.Sprintf("Firewall rule %s allows connections from the internet or any Azure customer.", names), svc),
			BusinessRisk:    "Outsiders can probe the database login directly from anywhere on the internet or from any other Azure tenant.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Reconnaissance", "Initial Access", "Collection"},
			MITRETechniques: []string{"T1595", "T1190", "T1530"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "The internet or any Azure tenant", Sublabel: "0.0.0.0 rule", Severity: sev},
				{ID: vulnID, Type: NodeNetwork, Label: "Broad database firewall rule", Sublabel: cloudNames(f, 2, "rule", "rules"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "PostgreSQL and MySQL databases in Azure", Sublabel: target, Severity: "critical"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1595", Label: "Reach database port past broad rule", Evidence: f.Found, Exploitability: 0.90},
				{From: vulnID, To: crownID, TechniqueID: "T1190", Label: "Attack login or read database records", Evidence: fmt.Sprintf("Broad firewall rules: %s", names), Exploitability: 0.88},
			},
			Steps: []string{
				step,
				"Anyone on the internet or inside another Azure tenant can connect to the database endpoint.",
				"An attacker tests stolen or guessed database credentials to read or alter stored records.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Remove broad 0.0.0.0 firewall rules on PostgreSQL and MySQL servers", "perimeter_firewall", "ISM-1416"),
			},
			DefenderKQL: "AzureDiagnostics\n| where TimeGenerated > ago(14d)\n| where ResourceType =~ \"FLEXIBLESERVERS\" and Category has_any (\"PostgreSQLLogs\", \"MySqlAuditLogs\")\n| extend Server = tostring(column_ifexists(\"Resource\", \"\")), Message = tostring(column_ifexists(\"Message\", \"\"))\n| summarize Events=count() by Server, Category",
		})
	}

	if f, ok := failed["AZ-ACI-PUBLIC"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "container group", "container groups")
		score := 78
		sev := cloudRiskSeverity(score)
		title := agree(n, "An Azure Container Instances group exposes a public IP address", "Azure Container Instances groups expose public IP addresses")
		entryID := "entry:cloud:azure-aci-public"
		vulnID := "vuln:cloud:az-aci-public"
		crownID := "crown:cloud:azure-aci-workloads"
		step := "One or more Azure Container Instances groups expose a public IP address directly to the internet."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			step = fmt.Sprintf("A public IP address is exposed on %s.", names)
		case f.WrongTotal > 0:
			step = fmt.Sprintf("A public IP address is exposed on %s in Azure.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-ACI-PUBLIC",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "internet",
			CrownJewel:      "Containerised workloads and secrets in Azure Container Instances",
			Likelihood:      cloudLikelihood(fmt.Sprintf("A public IP address makes %s directly reachable from the internet.", names), svc),
			BusinessRisk:    "Outsiders can scan and exploit open container ports without passing through your private network or web firewall.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Reconnaissance", "Initial Access"},
			MITRETechniques: []string{"T1595", "T1190"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "The internet", Sublabel: "Direct container IP", Severity: sev},
				{ID: vulnID, Type: NodeNetwork, Label: "Public Container Instances IP", Sublabel: cloudNames(f, 2, "group", "groups"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Containerised workloads and secrets in Azure Container Instances", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1595", Label: "Scan public container IP and ports", Evidence: f.Found, Exploitability: 0.84},
				{From: vulnID, To: crownID, TechniqueID: "T1190", Label: "Exploit exposed container service", Evidence: fmt.Sprintf("Public IP exposed on %s", names), Exploitability: 0.80},
			},
			Steps: []string{
				step,
				"Anyone on the internet can discover and connect to the container group's public IP address and ports.",
				"An attacker exploits an exposed service or weak secret to run code inside the container.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Move Azure Container Instances to a private virtual network IP", "perimeter_firewall", "ISM-1416"),
			},
			DefenderKQL: "AzureActivity\n| where TimeGenerated > ago(14d)\n| where OperationNameValue has \"Microsoft.ContainerInstance/containerGroups/write\"\n| project TimeGenerated, OperationNameValue, ActivityStatusValue, Caller, CallerIpAddress, ResourceGroup, SubscriptionId",
		})
	}

	if f, ok := failed["AZ-VAULT-PURGE"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "Key Vault", "Key Vaults")
		score := 76
		sev := cloudRiskSeverity(score)
		title := agree(n, "An Azure Key Vault can be permanently purged right away", "Azure Key Vaults can be permanently purged right away")
		entryID := "entry:cloud:azure-vault-purge"
		vulnID := "vuln:cloud:az-vault-purge"
		crownID := "crown:cloud:azure-vault-purge-keys"
		step := "One or more Azure Key Vaults do not have purge protection turned on."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			step = fmt.Sprintf("Purge protection is turned off on %s.", names)
		case f.WrongTotal > 0:
			step = fmt.Sprintf("Purge protection is turned off on %s in Azure.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-VAULT-PURGE",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "Encryption keys, secrets and certificates in Azure Key Vault",
			Likelihood:      cloudLikelihood(fmt.Sprintf("Deleted secrets and encryption keys in %s can be purged permanently before recovery.", names), svc),
			BusinessRisk:    "An attacker or rogue insider can permanently destroy secrets and customer-managed encryption keys, locking data out of recovery.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Stealth", "Credential Access"},
			MITRETechniques: []string{"T1070", "T1552"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "A compromised vault operator", Sublabel: "Delete permission", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Purge protection disabled", Sublabel: cloudNames(f, 2, "vault", "vaults"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Encryption keys, secrets and certificates in Azure Key Vault", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1070", Label: "Delete and permanently purge vault objects", Evidence: f.Found, Exploitability: 0.80},
				{From: vulnID, To: crownID, TechniqueID: "T1552", Label: "Destroy keys and secrets needed to recover data", Evidence: fmt.Sprintf("Purge protection off on %s", names), Exploitability: 0.78},
			},
			Steps: []string{
				step,
				"An attacker with compromised vault permissions deletes encryption keys, secrets or certificates.",
				"Because purge protection is off, they purge the objects immediately and block recovery.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Turn on purge protection on Azure Key Vaults", "cloud_config", "ISM-1515"),
			},
			DefenderKQL: "AzureActivity\n| where TimeGenerated > ago(14d)\n| where OperationNameValue has_any (\"Microsoft.KeyVault/vaults/purge\", \"Microsoft.KeyVault/vaults/delete\")\n| project TimeGenerated, OperationNameValue, ActivityStatusValue, Caller, CallerIpAddress, ResourceGroup, SubscriptionId",
		})
	}

	if f, ok := failed["AZ-STORAGE-CROSS-TENANT"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "storage account", "storage accounts")
		score := 76
		sev := cloudRiskSeverity(score)
		title := agree(n, "An Azure storage account allows copying data to another tenant", "Azure storage accounts allow copying data to another tenant")
		entryID := "entry:cloud:azure-storage-xtenant"
		vulnID := "vuln:cloud:az-storage-xtenant"
		crownID := "crown:cloud:azure-storage-xtenant-data"
		step := "One or more Azure storage accounts allow cross-tenant object replication."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			step = fmt.Sprintf("Cross-tenant object replication is allowed on %s.", names)
		case f.WrongTotal > 0:
			step = fmt.Sprintf("Cross-tenant object replication is allowed on %s in Azure.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-STORAGE-CROSS-TENANT",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "Blobs and archived records in Azure Storage",
			Likelihood:      cloudLikelihood(fmt.Sprintf("Object replication policies can send blobs out of your tenant from %s.", names), svc),
			BusinessRisk:    "An attacker with storage configuration rights can silently mirror sensitive data to an external Entra ID tenant.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Initial Access", "Collection"},
			MITRETechniques: []string{"T1078.004", "T1530"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "A compromised storage account admin", Sublabel: "Policy write access", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Cross-tenant replication allowed", Sublabel: cloudNames(f, 2, "account", "accounts"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Blobs and archived records in Azure Storage", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1078.004", Label: "Configure replication to an external tenant", Evidence: f.Found, Exploitability: 0.78},
				{From: vulnID, To: crownID, TechniqueID: "T1530", Label: "Mirror blobs outside your organisation", Evidence: fmt.Sprintf("Cross-tenant replication allowed on %s", names), Exploitability: 0.78},
			},
			Steps: []string{
				step,
				"An attacker with storage write permissions creates an object replication policy targeting a tenant they control.",
				"Azure copies matching blobs out to the external storage account continuously.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Turn off cross-tenant replication on Azure storage accounts", "cloud_config", "ISM-1420"),
			},
			DefenderKQL: "AzureActivity\n| where TimeGenerated > ago(14d)\n| where OperationNameValue has \"Microsoft.Storage/storageAccounts/objectReplicationPolicies\"\n| project TimeGenerated, OperationNameValue, ActivityStatusValue, Caller, CallerIpAddress, ResourceGroup, SubscriptionId",
		})
	}

	if f, ok := failed["AZ-MESSAGING-AUTH"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "messaging namespace", "messaging namespaces")
		score := 76
		sev := cloudRiskSeverity(score)
		title := agree(n, "An Azure Service Bus or Event Hubs namespace allows shared SAS keys", "Azure Service Bus or Event Hubs namespaces allow shared SAS keys")
		entryID := "entry:cloud:azure-messaging-auth"
		vulnID := "vuln:cloud:az-messaging-auth"
		crownID := "crown:cloud:azure-messaging-data"
		step := "One or more Service Bus or Event Hubs namespaces allow local SAS key authentication."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			step = fmt.Sprintf("Local SAS key authentication is enabled on %s.", names)
		case f.WrongTotal > 0:
			step = fmt.Sprintf("Local SAS key authentication is enabled on %s in Azure.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-MESSAGING-AUTH",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "Event streams, queued messages and integration pipelines",
			Likelihood:      cloudLikelihood(fmt.Sprintf("Shared SAS keys bypass Entra ID RBAC and MFA on %s.", names), svc),
			BusinessRisk:    "A leaked SAS key lets attackers read queued messages or inject forged events without an Entra ID identity or expiry.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Credential Access", "Collection"},
			MITRETechniques: []string{"T1552", "T1530"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "A leaked messaging SAS key", Sublabel: "Bypasses Entra ID", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Local SAS keys enabled", Sublabel: cloudNames(f, 2, "namespace", "namespaces"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Event streams, queued messages and integration pipelines", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1552", Label: "Authenticate with a leaked SAS key", Evidence: f.Found, Exploitability: 0.80},
				{From: vulnID, To: crownID, TechniqueID: "T1530", Label: "Read messages or inject events", Evidence: fmt.Sprintf("Local SAS keys enabled on %s", names), Exploitability: 0.78},
			},
			Steps: []string{
				step,
				"An attacker copies a SAS connection string from source code, build logs or an application setting.",
				"They read queued messages or publish forged events without Entra ID MFA or per-identity audit trails.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Disable local SAS keys on Service Bus and Event Hubs namespaces", "cloud_config", "E8-P5 / ISM-1508"),
			},
			DefenderKQL: "AzureActivity\n| where TimeGenerated > ago(14d)\n| where OperationNameValue has_any (\"Microsoft.ServiceBus/namespaces/AuthorizationRules/listKeys\", \"Microsoft.EventHub/namespaces/AuthorizationRules/listKeys\")\n| project TimeGenerated, OperationNameValue, ActivityStatusValue, Caller, CallerIpAddress, ResourceGroup, SubscriptionId",
		})
	}

	if f, ok := failed["AZ-AI-AUTH"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "AI services account", "AI services accounts")
		score := 76
		sev := cloudRiskSeverity(score)
		title := agree(n, "An Azure AI services account allows static API keys", "Azure AI services accounts allow static API keys")
		entryID := "entry:cloud:azure-ai-auth"
		vulnID := "vuln:cloud:az-ai-auth"
		crownID := "crown:cloud:azure-ai-data"
		step := "One or more Azure AI services accounts allow local API key authentication."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			step = fmt.Sprintf("Local API key authentication is enabled on %s.", names)
		case f.WrongTotal > 0:
			step = fmt.Sprintf("Local API key authentication is enabled on %s in Azure.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-AI-AUTH",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "AI models, prompt data and attached document indexes",
			Likelihood:      cloudLikelihood(fmt.Sprintf("Static API keys bypass Entra ID RBAC and MFA on %s.", names), svc),
			BusinessRisk:    "A leaked AI API key lets outsiders invoke models, access attached knowledge stores or run up costs without Entra ID checks.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Credential Access", "Collection"},
			MITRETechniques: []string{"T1552", "T1530"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "A leaked AI API key", Sublabel: "Bypasses Entra ID", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Static API keys enabled", Sublabel: cloudNames(f, 2, "account", "accounts"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "AI models, prompt data and attached document indexes", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1552", Label: "Authenticate with a static API key", Evidence: f.Found, Exploitability: 0.80},
				{From: vulnID, To: crownID, TechniqueID: "T1530", Label: "Query models and extract stored data", Evidence: fmt.Sprintf("Local API keys enabled on %s", names), Exploitability: 0.78},
			},
			Steps: []string{
				step,
				"An attacker retrieves a static API key from source code, client apps or logs.",
				"They call the AI services endpoint without Entra ID identity controls or MFA until the key is rotated.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Disable local API keys on Azure AI services accounts", "cloud_config", "E8-P5 / ISM-1508"),
			},
			DefenderKQL: "AzureActivity\n| where TimeGenerated > ago(14d)\n| where OperationNameValue has \"Microsoft.CognitiveServices/accounts/listKeys\"\n| project TimeGenerated, OperationNameValue, ActivityStatusValue, Caller, CallerIpAddress, ResourceGroup, SubscriptionId",
		})
	}

	if f, ok := failed["AZ-SYNAPSE-ENTRA"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "Synapse workspace", "Synapse workspaces")
		score := 76
		sev := cloudRiskSeverity(score)
		title := agree(n, "An Azure Synapse workspace allows local SQL passwords", "Azure Synapse workspaces allow local SQL passwords")
		entryID := "entry:cloud:azure-synapse-entra"
		vulnID := "vuln:cloud:az-synapse-entra"
		crownID := "crown:cloud:azure-synapse-data"
		step := "One or more Azure Synapse workspaces allow local SQL password authentication."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			step = fmt.Sprintf("Local SQL password authentication is enabled on %s.", names)
		case f.WrongTotal > 0:
			step = fmt.Sprintf("Local SQL password authentication is enabled on %s in Azure.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-SYNAPSE-ENTRA",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "Data warehouse tables and analytics pipelines in Synapse",
			Likelihood:      cloudLikelihood(fmt.Sprintf("Local SQL passwords bypass Entra ID MFA and Conditional Access on %s.", names), svc),
			BusinessRisk:    "A leaked or guessed SQL administrator password exposes warehouse tables and analytics data without MFA.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Initial Access", "Collection"},
			MITRETechniques: []string{"T1078.004", "T1530"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "A leaked Synapse SQL password", Sublabel: "Bypasses Entra ID", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "SQL password sign-in allowed", Sublabel: cloudNames(f, 2, "workspace", "workspaces"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Data warehouse tables and analytics pipelines in Synapse", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1078.004", Label: "Sign in with a local SQL password", Evidence: f.Found, Exploitability: 0.80},
				{From: vulnID, To: crownID, TechniqueID: "T1530", Label: "Query or export warehouse datasets", Evidence: fmt.Sprintf("Password authentication enabled on %s", names), Exploitability: 0.78},
			},
			Steps: []string{
				step,
				"An attacker steals or guesses a Synapse SQL login password from scripts, settings or backups.",
				"They sign in directly without Entra ID MFA and export warehouse tables.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Require Microsoft Entra ID-only authentication on Azure Synapse workspaces", "cloud_config", "E8-MFA / ISM-1508"),
			},
			DefenderKQL: "AzureActivity\n| where TimeGenerated > ago(14d)\n| where OperationNameValue has \"Microsoft.Synapse/workspaces/write\"\n| project TimeGenerated, OperationNameValue, ActivityStatusValue, Caller, CallerIpAddress, ResourceGroup, SubscriptionId",
		})
	}

	if f, ok := failed["AZ-AUTOMATION-AUTH"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "Automation account", "Automation accounts")
		score := 76
		sev := cloudRiskSeverity(score)
		title := agree(n, "An Azure Automation account allows local key authentication", "Azure Automation accounts allow local key authentication")
		entryID := "entry:cloud:azure-automation-auth"
		vulnID := "vuln:cloud:az-automation-auth"
		crownID := "crown:cloud:azure-automation"
		step := "Local key authentication is enabled on one or more Azure Automation accounts."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			step = fmt.Sprintf("Local key authentication is enabled on %s.", names)
		case f.WrongTotal > 0:
			step = fmt.Sprintf("Local key authentication is enabled on %s in Azure.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-AUTOMATION-AUTH",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "Runbooks, secrets and managed identities in Azure Automation",
			Likelihood:      cloudLikelihood(fmt.Sprintf("Local key authentication bypasses Entra ID MFA and RBAC on %s.", names), svc),
			BusinessRisk:    "Anyone holding a leaked Automation key or webhook can run arbitrary runbooks under the account's managed identity.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Credential Access", "Defense Evasion", "Persistence"},
			MITRETechniques: []string{"T1552", "T1078.004"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "A leaked Automation key", Sublabel: "Bypasses Entra ID", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Local auth enabled", Sublabel: cloudNames(f, 2, "account", "accounts"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Runbooks, secrets and managed identities in Azure Automation", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1552", Label: "Authenticate with a local key or webhook", Evidence: f.Found, Exploitability: 0.78},
				{From: vulnID, To: crownID, TechniqueID: "T1078.004", Label: "Execute runbooks as the Automation identity", Evidence: fmt.Sprintf("Local authentication enabled on %s", names), Exploitability: 0.76},
			},
			Steps: []string{
				step,
				"An attacker obtains an Automation registration key, hybrid worker token or webhook URL from scripts, logs or source control.",
				"Because local authentication is enabled, they trigger runbooks without Entra ID sign-in to steal variables or pivot with the account's Azure identity.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Disable local authentication on Azure Automation accounts", "cloud_config", "E8-MFA / ISM-1508"),
			},
			DefenderKQL: "AzureActivity\n| where TimeGenerated > ago(14d)\n| where OperationNameValue has_any (\"Microsoft.Automation/automationAccounts/listKeys\", \"Microsoft.Automation/automationAccounts/jobs/write\", \"Microsoft.Automation/automationAccounts/webhooks/write\")\n| project TimeGenerated, OperationNameValue, ActivityStatusValue, Caller, CallerIpAddress, ResourceGroup, SubscriptionId\n| order by TimeGenerated desc",
		})
	}

	if f, ok := failed["AZ-APPCONFIG-AUTH"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "App Configuration store", "App Configuration stores")
		score := 74
		sev := cloudRiskSeverity(score)
		title := agree(n, "An Azure App Configuration store allows local access keys", "Azure App Configuration stores allow local access keys")
		entryID := "entry:cloud:azure-appconfig-auth"
		vulnID := "vuln:cloud:az-appconfig-auth"
		crownID := "crown:cloud:azure-appconfig"
		step := "Local access keys are enabled on one or more Azure App Configuration stores."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			step = fmt.Sprintf("Local access keys are enabled on %s.", names)
		case f.WrongTotal > 0:
			step = fmt.Sprintf("Local access keys are enabled on %s in Azure.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-APPCONFIG-AUTH",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "Application settings, feature flags and Key Vault references",
			Likelihood:      cloudLikelihood(fmt.Sprintf("Shared access keys bypass Entra ID on %s.", names), svc),
			BusinessRisk:    "A leaked App Configuration connection string grants silent read or write access to application configuration and feature flags.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Credential Access", "Collection"},
			MITRETechniques: []string{"T1552", "T1530"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "A leaked connection string", Sublabel: "Bypasses Entra ID", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Local access keys enabled", Sublabel: cloudNames(f, 2, "store", "stores"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Application settings and Key Vault references", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1552", Label: "Use a static App Configuration access key", Evidence: f.Found, Exploitability: 0.78},
				{From: vulnID, To: crownID, TechniqueID: "T1530", Label: "Read or tamper with configuration keys", Evidence: fmt.Sprintf("Local access keys allowed on %s", names), Exploitability: 0.74},
			},
			Steps: []string{
				step,
				"An attacker extracts an App Configuration connection string from application code, CI logs or a compromised host.",
				"Using the static key, they read sensitive settings, enumerate Key Vault references or alter feature flags without Entra ID review.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Disable local access keys on Azure App Configuration stores", "cloud_config", "E8-MFA / ISM-1508"),
			},
			DefenderKQL: "AzureActivity\n| where TimeGenerated > ago(14d)\n| where OperationNameValue has_any (\"Microsoft.AppConfiguration/configurationStores/listKeys\", \"Microsoft.AppConfiguration/configurationStores/listKeyValue\")\n| project TimeGenerated, OperationNameValue, ActivityStatusValue, Caller, CallerIpAddress, ResourceGroup, SubscriptionId\n| order by TimeGenerated desc",
		})
	}

	if f, ok := failed["AZ-DATABRICKS-NPIP"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "Databricks workspace", "Databricks workspaces")
		score := 74
		sev := cloudRiskSeverity(score)
		title := agree(n, "An Azure Databricks workspace assigns public IPs to compute nodes", "Azure Databricks workspaces assign public IPs to compute nodes")
		entryID := "entry:cloud:azure-databricks-npip"
		vulnID := "vuln:cloud:az-databricks-npip"
		crownID := "crown:cloud:azure-databricks"
		step := "Secure cluster connectivity (no public IP) is disabled on one or more Azure Databricks workspaces."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			step = fmt.Sprintf("Public IPs are assigned to compute nodes in %s.", names)
		case f.WrongTotal > 0:
			step = fmt.Sprintf("Public IPs are assigned to compute nodes in %s in Azure.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-DATABRICKS-NPIP",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "internet",
			CrownJewel:      "Analytics clusters, notebooks and data lakes in Databricks",
			Likelihood:      cloudLikelihood(fmt.Sprintf("Cluster nodes have public IP addresses in %s.", names), svc),
			BusinessRisk:    "Assigning public IP addresses to Databricks cluster nodes increases exposure to direct inbound probing and network misconfiguration.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Reconnaissance", "Collection"},
			MITRETechniques: []string{"T1595", "T1530"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "The internet", Sublabel: "Public cluster IPs", Severity: sev},
				{ID: vulnID, Type: NodeNetwork, Label: "No public IP disabled", Sublabel: cloudNames(f, 2, "workspace", "workspaces"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Analytics clusters and data lakes in Databricks", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1595", Label: "Reach Databricks cluster node public IPs", Evidence: f.Found, Exploitability: 0.75},
				{From: vulnID, To: crownID, TechniqueID: "T1530", Label: "Access notebooks, jobs or attached storage", Evidence: fmt.Sprintf("Public cluster IPs enabled on %s", names), Exploitability: 0.73},
			},
			Steps: []string{
				step,
				"Cluster nodes in the Databricks data plane receive public IP addresses rather than using private relay connectivity.",
				"A network rule slip or vulnerable service exposes analytics jobs and data lake credentials directly to internet callers.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Enable secure cluster connectivity (no public IP) on Azure Databricks workspaces", "cloud_config", "ISM-1420"),
			},
			DefenderKQL: "AzureActivity\n| where TimeGenerated > ago(14d)\n| where OperationNameValue has \"Microsoft.Databricks/workspaces\"\n| project TimeGenerated, OperationNameValue, ActivityStatusValue, Caller, CallerIpAddress, ResourceGroup, SubscriptionId\n| order by TimeGenerated desc",
		})
	}

	if f, ok := failed["AZ-AKS-AZURE-RBAC"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "AKS cluster", "AKS clusters")
		score := 74
		sev := cloudRiskSeverity(score)
		title := agree(n, "An AKS cluster does not enforce Entra ID and Azure RBAC", "AKS clusters do not enforce Entra ID and Azure RBAC")
		entryID := "entry:cloud:azure-aks-azure-rbac"
		vulnID := "vuln:cloud:az-aks-azure-rbac"
		crownID := "crown:cloud:azure-aks-rbac"
		step := "Managed Microsoft Entra ID with Azure RBAC is not enabled on one or more AKS clusters."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			step = fmt.Sprintf("Managed Microsoft Entra ID with Azure RBAC is not enabled on %s.", names)
		case f.WrongTotal > 0:
			step = fmt.Sprintf("Managed Microsoft Entra ID with Azure RBAC is not enabled on %s in Azure.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-AKS-AZURE-RBAC",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "Kubernetes workloads and cluster secrets in AKS",
			Likelihood:      cloudLikelihood(fmt.Sprintf("Cluster authorisation bypasses central Azure RBAC on %s.", names), svc),
			BusinessRisk:    "Without managed Entra ID and Azure RBAC, cluster access drifts outside central Conditional Access, PIM and access reviews.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Defense Evasion", "Persistence", "Privilege Escalation"},
			MITRETechniques: []string{"T1078.004", "T1098"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "Unmanaged cluster access", Sublabel: "Outside Azure RBAC", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Azure RBAC for AKS disabled", Sublabel: cloudNames(f, 2, "cluster", "clusters"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Kubernetes workloads and cluster secrets in AKS", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1078.004", Label: "Use separate Kubernetes role bindings", Evidence: f.Found, Exploitability: 0.76},
				{From: vulnID, To: crownID, TechniqueID: "T1098", Label: "Retain or expand cluster-admin access", Evidence: fmt.Sprintf("Azure RBAC not enabled on %s", names), Exploitability: 0.74},
			},
			Steps: []string{
				step,
				"Permissions are granted inside Kubernetes separately from central Azure roles and Entra ID reviews.",
				"Stale or over-privileged cluster credentials persist undetected and allow control over workloads and secrets.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Enable managed Entra ID and Azure RBAC on AKS clusters", "cloud_config", "E8-P5 / ISM-1508"),
			},
			DefenderKQL: "AzureActivity\n| where TimeGenerated > ago(14d)\n| where OperationNameValue has_any (\"Microsoft.ContainerService/managedClusters/listClusterUserCredential\", \"Microsoft.ContainerService/managedClusters/listClusterAdminCredential\")\n| project TimeGenerated, OperationNameValue, ActivityStatusValue, Caller, CallerIpAddress, ResourceGroup, SubscriptionId\n| order by TimeGenerated desc",
		})
	}

	if f, ok := failed["AZ-WEB-CORS"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "web app", "web apps")
		score := 76
		sev := cloudRiskSeverity(score)
		title := agree(n, "An Azure web app allows wildcard CORS requests", "Azure web apps allow wildcard CORS requests")
		entryID := "entry:cloud:azure-web-cors"
		vulnID := "vuln:cloud:az-web-cors"
		crownID := "crown:cloud:azure-web-cors"
		step := "Wildcard (*) CORS origins are enabled on one or more Azure web apps."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			step = fmt.Sprintf("Wildcard (*) CORS origins are enabled on %s.", names)
		case f.WrongTotal > 0:
			step = fmt.Sprintf("Wildcard (*) CORS origins are enabled on %s in Azure.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-WEB-CORS",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "internet",
			CrownJewel:      "Web application APIs and user data",
			Likelihood:      cloudLikelihood(fmt.Sprintf("Wildcard CORS allows any origin to call %s.", names), svc),
			BusinessRisk:    "Untrusted websites visited by signed-in users can trigger cross-origin requests and read API responses exposed by wildcard CORS.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Initial Access", "Collection"},
			MITRETechniques: []string{"T1190", "T1530"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "An untrusted website", Sublabel: "Cross-origin call", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Wildcard CORS allowed", Sublabel: cloudNames(f, 2, "web app", "web apps"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Web application APIs and user data", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1190", Label: "Send cross-origin requests from any site", Evidence: f.Found, Exploitability: 0.78},
				{From: vulnID, To: crownID, TechniqueID: "T1530", Label: "Read exposed API responses", Evidence: fmt.Sprintf("Wildcard CORS enabled on %s", names), Exploitability: 0.76},
			},
			Steps: []string{
				step,
				"A user visits a malicious page that issues cross-origin requests to the Azure web app API.",
				"Because wildcard CORS accepts requests from any origin, the page can access responses or probe internal endpoints.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Replace wildcard CORS origins with explicit trusted origins on Azure web apps", "cloud_config", "ISM-1420"),
			},
			DefenderKQL: "AzureActivity\n| where TimeGenerated > ago(14d)\n| where OperationNameValue has \"Microsoft.Web/sites/config/write\"\n| project TimeGenerated, OperationNameValue, ActivityStatusValue, Caller, CallerIpAddress, ResourceGroup, SubscriptionId\n| order by TimeGenerated desc",
		})
	}

	if f, ok := failed["AZ-AI-OUTBOUND"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "AI services account", "AI services accounts")
		score := 72
		sev := cloudRiskSeverity(score)
		title := agree(n, "An Azure AI services account allows unrestricted outbound access", "Azure AI services accounts allow unrestricted outbound access")
		entryID := "entry:cloud:azure-ai-outbound"
		vulnID := "vuln:cloud:az-ai-outbound"
		crownID := "crown:cloud:azure-ai-outbound"
		step := "Outbound network access is unrestricted on one or more Azure AI services accounts."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			step = fmt.Sprintf("Outbound network access is unrestricted on %s.", names)
		case f.WrongTotal > 0:
			step = fmt.Sprintf("Outbound network access is unrestricted on %s in Azure.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-AI-OUTBOUND",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "Training data, prompts and connected storage in AI services",
			Likelihood:      cloudLikelihood(fmt.Sprintf("Outbound network access is not restricted on %s.", names), svc),
			BusinessRisk:    "Without outbound host restrictions, misused AI pipelines or prompt injections can direct requests to arbitrary external destinations.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Collection", "Credential Access"},
			MITRETechniques: []string{"T1530", "T1552"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "A compromised AI job or prompt", Sublabel: "Unrestricted egress", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Outbound access unrestricted", Sublabel: cloudNames(f, 2, "account", "accounts"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Training data and prompts in AI services", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1530", Label: "Direct outbound requests to arbitrary hosts", Evidence: f.Found, Exploitability: 0.74},
				{From: vulnID, To: crownID, TechniqueID: "T1552", Label: "Exfiltrate data or fetch untrusted endpoints", Evidence: fmt.Sprintf("Outbound restriction disabled on %s", names), Exploitability: 0.72},
			},
			Steps: []string{
				step,
				"A compromised caller or workflow configures the AI services account to connect to an external endpoint.",
				"Because no allowed FQDN list limits egress, data or credentials leave approved Azure boundaries.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Enable restrictOutboundNetworkAccess and an allowed FQDN list on Azure AI services accounts", "cloud_config", "ISM-1420"),
			},
			DefenderKQL: "AzureActivity\n| where TimeGenerated > ago(14d)\n| where OperationNameValue has \"Microsoft.CognitiveServices/accounts/write\"\n| project TimeGenerated, OperationNameValue, ActivityStatusValue, Caller, CallerIpAddress, ResourceGroup, SubscriptionId\n| order by TimeGenerated desc",
		})
	}

	fRsvImm, hasRsvImm := failed["AZ-BACKUP-IMMUTABLE"]
	fBvImm, hasBvImm := failed["AZ-BACKUPVAULT-IMMUTABLE"]
	if hasRsvImm || hasBvImm {
		var actions []RemediationAction
		var active []cloud.Finding
		var steps []string
		var gaps []string
		blast := 0
		if hasRsvImm {
			active = append(active, fRsvImm)
			blast += maxInt(cloudCount(fRsvImm), 1)
			names := cloudNames(fRsvImm, 3, "Recovery Services vault", "Recovery Services vaults")
			steps = append(steps, fmt.Sprintf("Immutability is not enabled or locked on %s.", names))
			gaps = append(gaps, cloudGapPhrase(fRsvImm.Problem))
			actions = append(actions, cloudAction(cloud.Azure, fRsvImm, "Enable and lock immutability on Azure Recovery Services vaults", "cloud_config", "E8-BK / ISM-1511"))
		}
		if hasBvImm {
			active = append(active, fBvImm)
			blast += maxInt(cloudCount(fBvImm), 1)
			names := cloudNames(fBvImm, 3, "Backup vault", "Backup vaults")
			steps = append(steps, fmt.Sprintf("Immutability is not enabled or locked on %s.", names))
			gaps = append(gaps, cloudGapPhrase(fBvImm.Problem))
			actions = append(actions, cloudAction(cloud.Azure, fBvImm, "Enable and lock immutability on Azure Backup vaults", "cloud_config", "E8-BK / ISM-1511"))
		}
		score := 86
		sev := cloudRiskSeverity(score)
		entryID := "entry:cloud:azure-backup-immutable"
		vulnID := "vuln:cloud:az-backup-immutable"
		crownID := "crown:cloud:azure-backups"
		steps = append(steps,
			"An attacker who takes over a backup administrator account or compromised automation deletes or shortens recovery point retention.",
			"Without locked immutability, backups are lost before ransomware recovery can begin.",
		)
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-BACKUP-IMMUTABLE",
			Title:           "Azure backups are not protected by locked immutability",
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "Cloud backups and ransomware recovery points in Azure",
			Likelihood:      cloudLikelihood(fmt.Sprintf("In Azure, %s.", andList(gaps)), svc),
			BusinessRisk:    "An attacker with compromised backup privileges can delete or alter recovery points, blocking restoration after ransomware or insider tampering.",
			BlastRadius:     blast,
			MITRETactics:    []string{"Initial Access", "Defense Evasion"},
			MITRETechniques: []string{"T1078.004", "T1070"},
			AffectedHosts:   cloudAffectedHosts(svc, active, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "A compromised backup admin", Sublabel: "Control-plane access", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Backup immutability missing", Sublabel: countOf(len(active), "vault type", "vault types"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Cloud backups and recovery points", Sublabel: target, Severity: "critical"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1078.004", Label: "Modify vault retention or protection settings", Evidence: andList(gaps), Exploitability: 0.86},
				{From: vulnID, To: crownID, TechniqueID: "T1070", Label: "Delete or expire mutable recovery points", Evidence: fmt.Sprintf("Immutability missing across %s", countOf(len(active), "vault type", "vault types")), Exploitability: 0.84},
			},
			Steps:         steps,
			BreakTheChain: actions,
			DefenderKQL:   "AzureActivity\n| where TimeGenerated > ago(14d)\n| where OperationNameValue has_any (\"Microsoft.RecoveryServices/vaults/backupFabrics/protectionContainers/protectedItems/delete\", \"Microsoft.DataProtection/backupVaults/backupInstances/delete\", \"Microsoft.RecoveryServices/vaults/backupconfig/write\")\n| project TimeGenerated, OperationNameValue, ActivityStatusValue, Caller, CallerIpAddress, ResourceGroup, SubscriptionId\n| order by TimeGenerated desc",
		})
	}

	if f, ok := failed["AZ-SQLMI-ENTRA"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "SQL Managed Instance", "SQL Managed Instances")
		score := 76
		sev := cloudRiskSeverity(score)
		title := agree(n, "An Azure SQL Managed Instance allows SQL password sign-in", "Azure SQL Managed Instances allow SQL password sign-in")
		entryID := "entry:cloud:azure-sqlmi-entra"
		vulnID := "vuln:cloud:az-sqlmi-entra"
		crownID := "crown:cloud:azure-sqlmi-entra"
		step := "SQL password authentication is enabled on one or more Azure SQL Managed Instances."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			step = fmt.Sprintf("SQL password authentication is enabled on %s.", names)
		case f.WrongTotal > 0:
			step = fmt.Sprintf("SQL password authentication is enabled on %s in Azure.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-SQLMI-ENTRA",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "Databases and enterprise records on SQL Managed Instances",
			Likelihood:      cloudLikelihood(fmt.Sprintf("Local SQL passwords bypass Entra ID MFA on %s.", names), svc),
			BusinessRisk:    "A leaked or guessed SQL login password gives direct database access without Entra ID MFA or Conditional Access.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Initial Access", "Collection"},
			MITRETechniques: []string{"T1078.004", "T1530"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "A leaked SQL login password", Sublabel: "Bypasses Entra ID", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "SQL password auth allowed", Sublabel: cloudNames(f, 2, "instance", "instances"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Databases on SQL Managed Instances", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1078.004", Label: "Sign in with a local SQL login", Evidence: f.Found, Exploitability: 0.78},
				{From: vulnID, To: crownID, TechniqueID: "T1530", Label: "Query or export database records", Evidence: fmt.Sprintf("SQL password authentication enabled on %s", names), Exploitability: 0.76},
			},
			Steps: []string{
				step,
				"An attacker obtains a local SQL administrator password from configuration files, logs or backups.",
				"They sign in without Entra ID MFA and extract records from hosted databases.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Require Microsoft Entra ID-only authentication on Azure SQL Managed Instances", "cloud_config", "E8-MFA / ISM-1508"),
			},
			DefenderKQL: "AzureActivity\n| where TimeGenerated > ago(14d)\n| where OperationNameValue has \"Microsoft.Sql/managedInstances/write\"\n| project TimeGenerated, OperationNameValue, ActivityStatusValue, Caller, CallerIpAddress, ResourceGroup, SubscriptionId\n| order by TimeGenerated desc",
		})
	}

	if f, ok := failed["AZ-VM-TRUSTED-LAUNCH"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "virtual machine", "virtual machines")
		score := 72
		sev := cloudRiskSeverity(score)
		title := agree(n, "An Azure virtual machine does not use Trusted Launch", "Azure virtual machines do not use Trusted Launch")
		entryID := "entry:cloud:azure-vm-untrusted"
		vulnID := "vuln:cloud:az-vm-untrusted"
		crownID := "crown:cloud:azure-vm-untrusted"
		step := "Trusted Launch with Secure Boot and vTPM is disabled on one or more Azure virtual machines."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			step = fmt.Sprintf("Trusted Launch is disabled on %s.", names)
		case f.WrongTotal > 0:
			step = fmt.Sprintf("Trusted Launch is disabled on %s in Azure.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-VM-UNTRUSTED",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "Virtual machine boot integrity and managed identities",
			Likelihood:      cloudLikelihood(fmt.Sprintf("Secure Boot and vTPM are not enforced on %s.", names), svc),
			BusinessRisk:    "Without Trusted Launch, bootkits or tampered firmware are harder to prevent and detect on compromised virtual machines.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Persistence", "Credential Access"},
			MITRETechniques: []string{"T1542.003", "T1552"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "OS-level compromise", Sublabel: "No Secure Boot/vTPM", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Trusted Launch disabled", Sublabel: cloudNames(f, 2, "VM", "VMs"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "VM boot integrity and identities", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1542.003", Label: "Tamper with boot chain without Secure Boot", Evidence: f.Found, Exploitability: 0.72},
				{From: vulnID, To: crownID, TechniqueID: "T1552", Label: "Persist below agents and steal identity tokens", Evidence: fmt.Sprintf("Trusted Launch missing on %s", names), Exploitability: 0.70},
			},
			Steps: []string{
				step,
				"An attacker with administrative access inside the guest OS modifies the boot chain without Secure Boot attestation blocking it.",
				"Persistent code survives restarts beneath endpoint agents and steals managed identity tokens.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Enable Trusted Launch with Secure Boot and vTPM on Azure virtual machines", "cloud_config", "ISM-1490"),
			},
			DefenderKQL: "AzureActivity\n| where TimeGenerated > ago(14d)\n| where OperationNameValue has \"Microsoft.Compute/virtualMachines/write\"\n| project TimeGenerated, OperationNameValue, ActivityStatusValue, Caller, CallerIpAddress, ResourceGroup, SubscriptionId\n| order by TimeGenerated desc",
		})
	}

	if f, ok := failed["AZ-LOGS-AUTH"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "Log Analytics workspace", "Log Analytics workspaces")
		score := 74
		sev := cloudRiskSeverity(score)
		title := agree(n, "An Azure Log Analytics workspace allows local key authentication", "Azure Log Analytics workspaces allow local key authentication")
		entryID := "entry:cloud:azure-logs-auth"
		vulnID := "vuln:cloud:az-logs-auth"
		crownID := "crown:cloud:azure-logs-auth"
		step := "Local key authentication is enabled on one or more Azure Log Analytics workspaces."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			step = fmt.Sprintf("Local key authentication is enabled on %s.", names)
		case f.WrongTotal > 0:
			step = fmt.Sprintf("Local key authentication is enabled on %s in Azure.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-LOGS-AUTH",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "Security audit logs and Sentinel telemetry",
			Likelihood:      cloudLikelihood(fmt.Sprintf("Shared workspace keys bypass Entra ID on %s.", names), svc),
			BusinessRisk:    "A leaked Log Analytics shared key lets an attacker inject misleading events or query sensitive security telemetry outside Entra ID RBAC.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Credential Access", "Defense Evasion"},
			MITRETechniques: []string{"T1552", "T1070"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "A leaked workspace key", Sublabel: "Bypasses Entra ID", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Local log auth enabled", Sublabel: cloudNames(f, 2, "workspace", "workspaces"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Security audit logs and telemetry", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1552", Label: "Authenticate with a shared workspace key", Evidence: f.Found, Exploitability: 0.76},
				{From: vulnID, To: crownID, TechniqueID: "T1070", Label: "Flood or obscure security monitoring logs", Evidence: fmt.Sprintf("Local key authentication enabled on %s", names), Exploitability: 0.72},
			},
			Steps: []string{
				step,
				"An attacker steals a Log Analytics workspace primary or secondary key from agent scripts or deployment templates.",
				"They bypass Entra ID RBAC to ingest forged events or disrupt detection accuracy.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Disable local key authentication on Azure Log Analytics workspaces", "cloud_config", "E8-MFA / ISM-1508"),
			},
			DefenderKQL: "AzureActivity\n| where TimeGenerated > ago(14d)\n| where OperationNameValue has \"Microsoft.OperationalInsights/workspaces/sharedKeys/action\"\n| project TimeGenerated, OperationNameValue, ActivityStatusValue, Caller, CallerIpAddress, ResourceGroup, SubscriptionId\n| order by TimeGenerated desc",
		})
	}

	if f, ok := failed["AZ-EVENTGRID-AUTH"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "Event Grid topic or domain", "Event Grid topics or domains")
		score := 74
		sev := cloudRiskSeverity(score)
		title := agree(n, "An Azure Event Grid resource allows shared access keys", "Azure Event Grid resources allow shared access keys")
		entryID := "entry:cloud:azure-eventgrid-auth"
		vulnID := "vuln:cloud:az-eventgrid-auth"
		crownID := "crown:cloud:azure-eventgrid-auth"
		step := "Local access key authentication is enabled on one or more Azure Event Grid topics or domains."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			step = fmt.Sprintf("Local access keys are enabled on %s.", names)
		case f.WrongTotal > 0:
			step = fmt.Sprintf("Local access keys are enabled on %s in Azure.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-EVENTGRID-AUTH",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "Event-driven automation and downstream cloud workflows",
			Likelihood:      cloudLikelihood(fmt.Sprintf("Static access keys bypass Entra ID on %s.", names), svc),
			BusinessRisk:    "Anyone holding a leaked Event Grid access key can publish spoofed events that trigger downstream functions, webhooks or automation.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Credential Access", "Collection"},
			MITRETechniques: []string{"T1552", "T1530"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "A leaked Event Grid key", Sublabel: "Bypasses Entra ID", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Local access keys enabled", Sublabel: cloudNames(f, 2, "topic", "topics"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Event-driven automation workflows", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1552", Label: "Authenticate with a static Event Grid key", Evidence: f.Found, Exploitability: 0.76},
				{From: vulnID, To: crownID, TechniqueID: "T1530", Label: "Inject events or harvest workflow triggers", Evidence: fmt.Sprintf("Local access keys enabled on %s", names), Exploitability: 0.72},
			},
			Steps: []string{
				step,
				"An attacker extracts an Event Grid SAS key from application configuration or CI logs.",
				"They publish forged events without Entra ID sign-in to trigger automated downstream actions.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Disable local key authentication on Azure Event Grid topics and domains", "cloud_config", "E8-MFA / ISM-1508"),
			},
			DefenderKQL: "AzureActivity\n| where TimeGenerated > ago(14d)\n| where OperationNameValue has_any (\"Microsoft.EventGrid/topics/listKeys\", \"Microsoft.EventGrid/domains/listKeys\")\n| project TimeGenerated, OperationNameValue, ActivityStatusValue, Caller, CallerIpAddress, ResourceGroup, SubscriptionId\n| order by TimeGenerated desc",
		})
	}

	if f, ok := failed["AZ-SUBNET-NO-NSG"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "virtual network", "virtual networks")
		score := 76
		sev := cloudRiskSeverity(score)
		title := agree(n, "An Azure virtual network has a subnet without an NSG", "Azure virtual networks have subnets without NSGs")
		entryID := "entry:cloud:azure-subnet-no-nsg"
		vulnID := "vuln:cloud:az-subnet-no-nsg"
		crownID := "crown:cloud:azure-subnet-workloads"
		step := "One or more workload subnets in Azure lack an attached network security group."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			step = fmt.Sprintf("Workload subnets lack network security groups in %s.", names)
		case f.WrongTotal > 0:
			step = fmt.Sprintf("Workload subnets lack network security groups in %s in Azure.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-SUBNET-NO-NSG",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "network",
			CrownJewel:      "Workloads inside Azure virtual network subnets",
			Likelihood:      cloudLikelihood(fmt.Sprintf("Workload subnets lack network security groups in %s.", names), svc),
			BusinessRisk:    "Without subnet-level filtering, lateral movement and unexpected inbound traffic reach workloads unimpeded.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Discovery", "Lateral Movement"},
			MITRETechniques: []string{"T1046", "T1021"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "A reachable VNet peer or host", Sublabel: "Unfiltered subnet", Severity: sev},
				{ID: vulnID, Type: NodeNetwork, Label: "Subnet has no NSG", Sublabel: cloudNames(f, 2, "VNet", "VNets"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Workloads inside Azure subnets", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1046", Label: "Scan hosts inside the unfiltered subnet", Evidence: f.Found, Exploitability: 0.78},
				{From: vulnID, To: crownID, TechniqueID: "T1021", Label: "Move laterally to exposed services", Evidence: fmt.Sprintf("Missing subnet NSG in %s", names), Exploitability: 0.76},
			},
			Steps: []string{
				step,
				"A compromised host or peered network reaches the subnet with no subnet-level traffic rules.",
				"The attacker scans and connects directly to internal services deployed inside the subnet.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Attach network security groups to Azure virtual network workload subnets", "cloud_config", "ISM-1420"),
			},
			DefenderKQL: "AzureActivity\n| where TimeGenerated > ago(14d)\n| where OperationNameValue has \"Microsoft.Network/virtualNetworks/subnets/write\"\n| project TimeGenerated, OperationNameValue, ActivityStatusValue, Caller, CallerIpAddress, ResourceGroup, SubscriptionId\n| order by TimeGenerated desc",
		})
	}

	if f, ok := failed["AZ-AML-MANAGED-NET"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "Machine Learning workspace", "Machine Learning workspaces")
		score := 72
		sev := cloudRiskSeverity(score)
		title := agree(n, "An Azure ML workspace allows unrestricted outbound traffic", "Azure ML workspaces allow unrestricted outbound traffic")
		entryID := "entry:cloud:azure-aml-managed-net"
		vulnID := "vuln:cloud:az-aml-managed-net"
		crownID := "crown:cloud:azure-aml-data"
		step := "Managed network outbound isolation is not restricted to approved destinations on one or more Azure ML workspaces."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			step = fmt.Sprintf("Managed network outbound access is unrestricted in %s.", names)
		case f.WrongTotal > 0:
			step = fmt.Sprintf("Managed network outbound access is unrestricted in %s in Azure.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-AML-MANAGED-NET",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "Training datasets, models and credentials in Azure ML",
			Likelihood:      cloudLikelihood(fmt.Sprintf("Managed network isolation is not set to AllowOnlyApprovedOutbound in %s.", names), svc),
			BusinessRisk:    "Compromised notebooks or training jobs can exfiltrate datasets and secrets to arbitrary internet hosts.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Collection", "Credential Access"},
			MITRETechniques: []string{"T1530", "T1552"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "A compromised ML job", Sublabel: "Unrestricted egress", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "ML outbound isolation missing", Sublabel: cloudNames(f, 2, "workspace", "workspaces"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Datasets and models in Azure ML", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1530", Label: "Stage training datasets inside managed compute", Evidence: f.Found, Exploitability: 0.74},
				{From: vulnID, To: crownID, TechniqueID: "T1552", Label: "Send datasets or tokens to external endpoints", Evidence: fmt.Sprintf("Managed network isolation missing in %s", names), Exploitability: 0.72},
			},
			Steps: []string{
				step,
				"A malicious package, notebook cell or compromised job runs on Azure ML managed compute.",
				"Because outbound egress is not limited to approved destinations, data leaves Azure directly.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Set managedNetwork.isolationMode to AllowOnlyApprovedOutbound on Azure ML workspaces", "cloud_config", "ISM-1420"),
			},
			DefenderKQL: "AzureActivity\n| where TimeGenerated > ago(14d)\n| where OperationNameValue has \"Microsoft.MachineLearningServices/workspaces/write\"\n| project TimeGenerated, OperationNameValue, ActivityStatusValue, Caller, CallerIpAddress, ResourceGroup, SubscriptionId\n| order by TimeGenerated desc",
		})
	}

	if f, ok := failed["AZ-SEARCH-AUTH"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "AI Search service", "AI Search services")
		score := 74
		sev := cloudRiskSeverity(score)
		title := agree(n, "An Azure AI Search service allows local API keys", "Azure AI Search services allow local API keys")
		entryID := "entry:cloud:azure-search-auth"
		vulnID := "vuln:cloud:az-search-auth"
		crownID := "crown:cloud:azure-search-auth"
		step := "Local API key authentication is enabled on one or more Azure AI Search services."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			step = fmt.Sprintf("Local API keys are enabled on %s.", names)
		case f.WrongTotal > 0:
			step = fmt.Sprintf("Local API keys are enabled on %s in Azure.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-SEARCH-AUTH",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "Indexed enterprise documents and vector stores in AI Search",
			Likelihood:      cloudLikelihood(fmt.Sprintf("Static API keys bypass Entra ID on %s.", names), svc),
			BusinessRisk:    "A leaked AI Search admin or query key exposes indexed documents and embeddings without Entra ID sign-in or MFA.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Credential Access", "Collection"},
			MITRETechniques: []string{"T1552", "T1530"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "A leaked AI Search key", Sublabel: "Bypasses Entra ID", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Local API keys enabled", Sublabel: cloudNames(f, 2, "service", "services"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Indexed documents in AI Search", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1552", Label: "Authenticate with a static search key", Evidence: f.Found, Exploitability: 0.76},
				{From: vulnID, To: crownID, TechniqueID: "T1530", Label: "Query or modify search indexes", Evidence: fmt.Sprintf("Local API keys enabled on %s", names), Exploitability: 0.74},
			},
			Steps: []string{
				step,
				"An attacker extracts an AI Search admin or query key from code, scripts or CI logs.",
				"They query or alter indexed enterprise knowledge bases without Entra ID authorisation.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Disable local API key authentication on Azure AI Search services", "cloud_config", "E8-MFA / ISM-1508"),
			},
			DefenderKQL: "AzureActivity\n| where TimeGenerated > ago(14d)\n| where OperationNameValue has_any (\"Microsoft.Search/searchServices/listAdminKeys\", \"Microsoft.Search/searchServices/listQueryKeys\")\n| project TimeGenerated, OperationNameValue, ActivityStatusValue, Caller, CallerIpAddress, ResourceGroup, SubscriptionId\n| order by TimeGenerated desc",
		})
	}

	if f, ok := failed["AZ-IOTHUB-AUTH"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "IoT hub", "IoT hubs")
		score := 74
		sev := cloudRiskSeverity(score)
		title := agree(n, "An Azure IoT Hub allows local SAS keys", "Azure IoT Hubs allow local SAS keys")
		entryID := "entry:cloud:azure-iothub-auth"
		vulnID := "vuln:cloud:az-iothub-auth"
		crownID := "crown:cloud:azure-iothub-auth"
		step := "Local shared access key authentication is enabled on one or more Azure IoT Hubs."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			step = fmt.Sprintf("Local shared access keys are enabled on %s.", names)
		case f.WrongTotal > 0:
			step = fmt.Sprintf("Local shared access keys are enabled on %s in Azure.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-IOTHUB-AUTH",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "Device fleets, telemetry and cloud-to-device commands",
			Likelihood:      cloudLikelihood(fmt.Sprintf("Shared access keys bypass Entra ID on %s.", names), svc),
			BusinessRisk:    "A leaked IoT Hub shared access key lets attackers read device telemetry or issue unauthorised commands to connected devices.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Credential Access", "Collection"},
			MITRETechniques: []string{"T1552", "T1530"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "A leaked IoT Hub key", Sublabel: "Bypasses Entra ID", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Local SAS auth enabled", Sublabel: cloudNames(f, 2, "hub", "hubs"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "IoT device fleets and telemetry", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1552", Label: "Authenticate with a static IoT Hub key", Evidence: f.Found, Exploitability: 0.76},
				{From: vulnID, To: crownID, TechniqueID: "T1530", Label: "Read telemetry or send device commands", Evidence: fmt.Sprintf("Local SAS keys enabled on %s", names), Exploitability: 0.74},
			},
			Steps: []string{
				step,
				"An attacker obtains an IoT Hub policy key from embedded config, scripts or logs.",
				"They connect without Entra ID sign-in to inject telemetry or control connected devices.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Disable local SAS authentication on Azure IoT Hubs", "cloud_config", "E8-MFA / ISM-1508"),
			},
			DefenderKQL: "AzureActivity\n| where TimeGenerated > ago(14d)\n| where OperationNameValue has \"Microsoft.Devices/IotHubs/listkeys\"\n| project TimeGenerated, OperationNameValue, ActivityStatusValue, Caller, CallerIpAddress, ResourceGroup, SubscriptionId\n| order by TimeGenerated desc",
		})
	}

	if f, ok := failed["AZ-BATCH-AUTH"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "Batch account", "Batch accounts")
		score := 74
		sev := cloudRiskSeverity(score)
		title := agree(n, "An Azure Batch account allows shared key authentication", "Azure Batch accounts allow shared key authentication")
		entryID := "entry:cloud:azure-batch-auth"
		vulnID := "vuln:cloud:az-batch-auth"
		crownID := "crown:cloud:azure-batch-auth"
		step := "Shared key authentication is enabled on one or more Azure Batch accounts."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			step = fmt.Sprintf("Shared key authentication is enabled on %s.", names)
		case f.WrongTotal > 0:
			step = fmt.Sprintf("Shared key authentication is enabled on %s in Azure.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-BATCH-AUTH",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "Batch compute pools, jobs and managed identities",
			Likelihood:      cloudLikelihood(fmt.Sprintf("Shared account keys bypass Entra ID on %s.", names), svc),
			BusinessRisk:    "A leaked Batch account key allows submitting arbitrary compute jobs and accessing attached storage or managed identities.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Credential Access", "Defense Evasion"},
			MITRETechniques: []string{"T1552", "T1078.004"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "A leaked Batch key", Sublabel: "Bypasses Entra ID", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "SharedKey auth enabled", Sublabel: cloudNames(f, 2, "account", "accounts"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Batch pools and compute workloads", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1552", Label: "Authenticate with a Batch shared key", Evidence: f.Found, Exploitability: 0.76},
				{From: vulnID, To: crownID, TechniqueID: "T1078.004", Label: "Submit unauthorised compute jobs", Evidence: fmt.Sprintf("Shared key authentication enabled on %s", names), Exploitability: 0.74},
			},
			Steps: []string{
				step,
				"An attacker steals a Batch shared key from scripts, job templates or CI logs.",
				"They schedule compute tasks without Entra ID sign-in or RBAC reviews.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Remove SharedKey authentication from Azure Batch accounts", "cloud_config", "E8-MFA / ISM-1508"),
			},
			DefenderKQL: "AzureActivity\n| where TimeGenerated > ago(14d)\n| where OperationNameValue has \"Microsoft.Batch/batchAccounts/listKeys\"\n| project TimeGenerated, OperationNameValue, ActivityStatusValue, Caller, CallerIpAddress, ResourceGroup, SubscriptionId\n| order by TimeGenerated desc",
		})
	}

	if f, ok := failed["AZ-GRAFANA-APIKEY"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "Managed Grafana workspace", "Managed Grafana workspaces")
		score := 72
		sev := cloudRiskSeverity(score)
		title := agree(n, "An Azure Managed Grafana workspace allows API keys", "Azure Managed Grafana workspaces allow API keys")
		entryID := "entry:cloud:azure-grafana-apikey"
		vulnID := "vuln:cloud:az-grafana-apikey"
		crownID := "crown:cloud:azure-grafana-apikey"
		step := "Static API key authentication is enabled on one or more Azure Managed Grafana workspaces."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			step = fmt.Sprintf("API key authentication is enabled on %s.", names)
		case f.WrongTotal > 0:
			step = fmt.Sprintf("API key authentication is enabled on %s in Azure.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-GRAFANA-APIKEY",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "Observability dashboards, alerts and connected data sources",
			Likelihood:      cloudLikelihood(fmt.Sprintf("Static API keys bypass Entra ID on %s.", names), svc),
			BusinessRisk:    "A leaked Grafana API key lets attackers query operational dashboards, alter alerts or access connected monitoring sources.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Credential Access", "Collection"},
			MITRETechniques: []string{"T1552", "T1530"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "A leaked Grafana API key", Sublabel: "Bypasses Entra ID", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Grafana API keys enabled", Sublabel: cloudNames(f, 2, "workspace", "workspaces"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Dashboards and telemetry sources", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1552", Label: "Use a static Grafana API key", Evidence: f.Found, Exploitability: 0.74},
				{From: vulnID, To: crownID, TechniqueID: "T1530", Label: "Read dashboards or alter monitoring alerts", Evidence: fmt.Sprintf("API keys enabled on %s", names), Exploitability: 0.72},
			},
			Steps: []string{
				step,
				"An attacker recovers a long-lived Grafana API key from automation scripts or tickets.",
				"They inspect dashboards and connected data sources without Entra ID MFA.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Disable API key creation on Azure Managed Grafana workspaces", "cloud_config", "E8-MFA / ISM-1508"),
			},
			DefenderKQL: "AzureActivity\n| where TimeGenerated > ago(14d)\n| where OperationNameValue has \"Microsoft.Dashboard/grafana/write\"\n| project TimeGenerated, OperationNameValue, ActivityStatusValue, Caller, CallerIpAddress, ResourceGroup, SubscriptionId\n| order by TimeGenerated desc",
		})
	}

	if f, ok := failed["AZ-REGISTRY-EXPORT"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "container registry", "container registries")
		score := 72
		sev := cloudRiskSeverity(score)
		title := agree(n, "An Azure container registry allows unrestricted image exports", "Azure container registries allow unrestricted image exports")
		entryID := "entry:cloud:azure-registry-export"
		vulnID := "vuln:cloud:az-registry-export"
		crownID := "crown:cloud:azure-registry-export"
		step := "Artifact export policy is not disabled on one or more Azure container registries."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			step = fmt.Sprintf("Export policy is enabled on %s.", names)
		case f.WrongTotal > 0:
			step = fmt.Sprintf("Export policy is enabled on %s in Azure.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-REGISTRY-EXPORT",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "Private container images, application code and build artefacts",
			Likelihood:      cloudLikelihood(fmt.Sprintf("Image exports are permitted from %s.", names), svc),
			BusinessRisk:    "A compromised caller with export permissions can copy private container images and embedded logic to external registries.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Collection", "Credential Access"},
			MITRETechniques: []string{"T1530", "T1552"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "A compromised registry identity", Sublabel: "Export pipeline access", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Image export policy enabled", Sublabel: cloudNames(f, 2, "registry", "registries"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Private container images and code", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1530", Label: "Export private images from the registry", Evidence: f.Found, Exploitability: 0.74},
				{From: vulnID, To: crownID, TechniqueID: "T1552", Label: "Extract source code or secrets from layers", Evidence: fmt.Sprintf("Export policy enabled on %s", names), Exploitability: 0.72},
			},
			Steps: []string{
				step,
				"An attacker with registry permissions creates an export job pointing to an external destination.",
				"Private container layers are copied outside Azure and inspected for application secrets.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Disable exportPolicy on Azure container registries", "cloud_config", "ISM-1420"),
			},
			DefenderKQL: "AzureActivity\n| where TimeGenerated > ago(14d)\n| where OperationNameValue has_any (\"Microsoft.ContainerRegistry/registries/exportPipeline/write\", \"Microsoft.ContainerRegistry/registries/write\")\n| project TimeGenerated, OperationNameValue, ActivityStatusValue, Caller, CallerIpAddress, ResourceGroup, SubscriptionId\n| order by TimeGenerated desc",
		})
	}

	fWinPatch, hasWinPatch := failed["AZ-VM-PATCH-MODE"]
	fVMSSUpgrade, hasVMSSUpgrade := failed["AZ-VMSS-AUTO-UPGRADE"]
	if hasWinPatch || hasVMSSUpgrade {
		var actions []RemediationAction
		var active []cloud.Finding
		var steps []string
		var gaps []string
		blast := 0
		if hasWinPatch {
			active = append(active, fWinPatch)
			blast += maxInt(cloudCount(fWinPatch), 1)
			names := cloudNames(fWinPatch, 3, "Windows virtual machine", "Windows virtual machines")
			steps = append(steps, fmt.Sprintf("Automatic OS patching is disabled or manual on %s.", names))
			gaps = append(gaps, cloudGapPhrase(fWinPatch.Problem))
			actions = append(actions, cloudAction(cloud.Azure, fWinPatch, "Enable automatic OS patching on Windows virtual machines", "cloud_config", "E8-POS / ISM-1691"))
		}
		if hasVMSSUpgrade {
			active = append(active, fVMSSUpgrade)
			blast += maxInt(cloudCount(fVMSSUpgrade), 1)
			names := cloudNames(fVMSSUpgrade, 3, "virtual machine scale set", "virtual machine scale sets")
			steps = append(steps, fmt.Sprintf("Automatic OS image upgrades are disabled on %s.", names))
			gaps = append(gaps, cloudGapPhrase(fVMSSUpgrade.Problem))
			actions = append(actions, cloudAction(cloud.Azure, fVMSSUpgrade, "Enable automatic OS image upgrades on virtual machine scale sets", "cloud_config", "E8-POS / ISM-1691"))
		}
		score := 74
		sev := cloudRiskSeverity(score)
		entryID := "entry:cloud:azure-vm-patching"
		vulnID := "vuln:cloud:az-vm-patching"
		crownID := "crown:cloud:azure-vm-patching"
		steps = append(steps,
			"Unpatched operating systems remain exposed to publicly known exploits past remediation windows.",
			"An attacker exploits a missed OS patch to gain execution or valid access on Azure compute instances.",
		)
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-VM-PATCHING",
			Title:           "Azure compute instances lack automatic OS patching",
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "network",
			CrownJewel:      "Azure virtual machines, scale sets and hosted workloads",
			Likelihood:      cloudLikelihood(fmt.Sprintf("In Azure, %s.", andList(gaps)), svc),
			BusinessRisk:    "Windows virtual machines and scale sets without automatic patching accumulate known OS vulnerabilities that attackers exploit for initial access or privilege escalation.",
			BlastRadius:     blast,
			MITRETactics:    []string{"Initial Access", "Defense Evasion"},
			MITRETechniques: []string{"T1190", "T1078.004"},
			AffectedHosts:   cloudAffectedHosts(svc, active, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "Known OS vulnerability", Sublabel: "Unpatched compute", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Automatic OS patching off", Sublabel: countOf(len(active), "compute type", "compute types"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Azure VMs and scale sets", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1190", Label: "Target an unpatched operating system", Evidence: andList(gaps), Exploitability: 0.76},
				{From: vulnID, To: crownID, TechniqueID: "T1078.004", Label: "Gain execution or credentials on compute", Evidence: fmt.Sprintf("Automatic patching missing across %s", countOf(len(active), "compute type", "compute types")), Exploitability: 0.74},
			},
			Steps:         steps,
			BreakTheChain: actions,
			DefenderKQL:   "AzureActivity\n| where TimeGenerated > ago(14d)\n| where OperationNameValue has_any (\"Microsoft.Compute/virtualMachines/write\", \"Microsoft.Compute/virtualMachineScaleSets/write\")\n| project TimeGenerated, OperationNameValue, ActivityStatusValue, Caller, CallerIpAddress, ResourceGroup, SubscriptionId\n| order by TimeGenerated desc",
		})
	}

	if f, ok := failed["AZ-AKS-DEFENDER"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "AKS cluster", "AKS clusters")
		score := 74
		sev := cloudRiskSeverity(score)
		title := agree(n, "An AKS cluster disables the Microsoft Defender runtime sensor", "AKS clusters disable the Microsoft Defender runtime sensor")
		entryID := "entry:cloud:azure-aks-defender"
		vulnID := "vuln:cloud:az-aks-defender"
		crownID := "crown:cloud:azure-aks-defender"
		step := "Microsoft Defender threat detection sensor is disabled on one or more AKS clusters."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			step = fmt.Sprintf("Microsoft Defender threat detection sensor is disabled on %s.", names)
		case f.WrongTotal > 0:
			step = fmt.Sprintf("Microsoft Defender threat detection sensor is disabled on %s in Azure.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-AKS-DEFENDER",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "AKS clusters, container workloads and Kubernetes APIs",
			Likelihood:      cloudLikelihood(fmt.Sprintf("Runtime container threat monitoring is disabled on %s.", names), svc),
			BusinessRisk:    "Without the Defender sensor enabled, suspicious pod execution, container escapes and Kubernetes API abuse go undetected.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Defense Evasion", "Initial Access"},
			MITRETechniques: []string{"T1070", "T1078.004"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "A compromised pod or caller", Sublabel: "Unmonitored cluster", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Defender AKS sensor off", Sublabel: cloudNames(f, 2, "cluster", "clusters"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "AKS workloads and secrets", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1070", Label: "Operate inside an unmonitored cluster", Evidence: f.Found, Exploitability: 0.76},
				{From: vulnID, To: crownID, TechniqueID: "T1078.004", Label: "Abuse cluster credentials or escape pods", Evidence: fmt.Sprintf("Defender sensor disabled on %s", names), Exploitability: 0.74},
			},
			Steps: []string{
				step,
				"An attacker gains access to a pod or Kubernetes API credential in the cluster.",
				"Because runtime threat detection is off, lateral movement and container abuse proceed without Defender alerts.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Enable the Microsoft Defender threat detection sensor on AKS clusters", "cloud_config", "ISM-1420"),
			},
			DefenderKQL: "AzureActivity\n| where TimeGenerated > ago(14d)\n| where OperationNameValue has \"Microsoft.ContainerService/managedClusters/write\"\n| project TimeGenerated, OperationNameValue, ActivityStatusValue, Caller, CallerIpAddress, ResourceGroup, SubscriptionId\n| order by TimeGenerated desc",
		})
	}

	if f, ok := failed["AZ-AKS-WORKLOAD-IDENTITY"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "AKS cluster", "AKS clusters")
		score := 74
		sev := cloudRiskSeverity(score)
		title := agree(n, "An AKS cluster disables Entra Workload Identity", "AKS clusters disable Entra Workload Identity")
		entryID := "entry:cloud:azure-aks-workload-id"
		vulnID := "vuln:cloud:az-aks-workload-id"
		crownID := "crown:cloud:azure-aks-workload-id"
		step := "OIDC issuer or Entra Workload Identity is disabled on one or more AKS clusters."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			step = fmt.Sprintf("OIDC issuer or Entra Workload Identity is disabled on %s.", names)
		case f.WrongTotal > 0:
			step = fmt.Sprintf("OIDC issuer or Entra Workload Identity is disabled on %s in Azure.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-AKS-WORKLOAD-ID",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "Azure secrets and APIs accessed by AKS workloads",
			Likelihood:      cloudLikelihood(fmt.Sprintf("Pods on %s must fall back to static secrets or broad node identities.", names), svc),
			BusinessRisk:    "Without federated Workload Identity, static service principal secrets or over-privileged node identities can be stolen from pods.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Credential Access", "Initial Access"},
			MITRETechniques: []string{"T1552", "T1078.004"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "A compromised pod", Sublabel: "Static credential exposure", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Workload Identity disabled", Sublabel: cloudNames(f, 2, "cluster", "clusters"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Azure APIs and Key Vaults", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1552", Label: "Read static secrets or node identity tokens", Evidence: f.Found, Exploitability: 0.76},
				{From: vulnID, To: crownID, TechniqueID: "T1078.004", Label: "Authenticate to Azure APIs from stolen credentials", Evidence: fmt.Sprintf("Workload Identity disabled on %s", names), Exploitability: 0.74},
			},
			Steps: []string{
				step,
				"Workloads store long-lived Azure client secrets in Kubernetes secrets or share broad node identities.",
				"An attacker who reads pod environment variables or secrets reuses those credentials outside the cluster.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Enable OIDC issuer and Entra Workload Identity on AKS clusters", "cloud_config", "E8-MFA / ISM-1508"),
			},
			DefenderKQL: "AzureActivity\n| where TimeGenerated > ago(14d)\n| where OperationNameValue has_any (\"Microsoft.ContainerService/managedClusters/write\", \"Microsoft.ManagedIdentity/userAssignedIdentities/federatedIdentityCredentials/write\")\n| project TimeGenerated, OperationNameValue, ActivityStatusValue, Caller, CallerIpAddress, ResourceGroup, SubscriptionId\n| order by TimeGenerated desc",
		})
	}

	fSignalR, hasSignalR := failed["AZ-SIGNALR-AUTH"]
	fPubSub, hasPubSub := failed["AZ-WEBPUBSUB-AUTH"]
	if hasSignalR || hasPubSub {
		var actions []RemediationAction
		var active []cloud.Finding
		var steps []string
		var gaps []string
		blast := 0
		if hasSignalR {
			active = append(active, fSignalR)
			blast += maxInt(cloudCount(fSignalR), 1)
			names := cloudNames(fSignalR, 3, "SignalR service", "SignalR services")
			steps = append(steps, fmt.Sprintf("Local access keys are enabled on %s.", names))
			gaps = append(gaps, cloudGapPhrase(fSignalR.Problem))
			actions = append(actions, cloudAction(cloud.Azure, fSignalR, "Disable local access keys on Azure SignalR services", "cloud_config", "E8-MFA / ISM-1508"))
		}
		if hasPubSub {
			active = append(active, fPubSub)
			blast += maxInt(cloudCount(fPubSub), 1)
			names := cloudNames(fPubSub, 3, "Web PubSub service", "Web PubSub services")
			steps = append(steps, fmt.Sprintf("Local access keys are enabled on %s.", names))
			gaps = append(gaps, cloudGapPhrase(fPubSub.Problem))
			actions = append(actions, cloudAction(cloud.Azure, fPubSub, "Disable local access keys on Azure Web PubSub services", "cloud_config", "E8-MFA / ISM-1508"))
		}
		score := 74
		sev := cloudRiskSeverity(score)
		entryID := "entry:cloud:azure-signalr-auth"
		vulnID := "vuln:cloud:az-signalr-auth"
		crownID := "crown:cloud:azure-signalr-auth"
		steps = append(steps,
			"An attacker obtains a shared access key from application configuration, source code or logs.",
			"They connect outside Entra ID to intercept real-time messages or send forged hub events.",
		)
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-SIGNALR-AUTH",
			Title:           "Azure real-time messaging services allow local access keys",
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "Real-time application hubs and client messages",
			Likelihood:      cloudLikelihood(fmt.Sprintf("In Azure, %s.", andList(gaps)), svc),
			BusinessRisk:    "Shared SignalR and Web PubSub keys bypass Entra ID authentication, letting holders join hubs or broadcast forged events until rotated.",
			BlastRadius:     blast,
			MITRETactics:    []string{"Credential Access", "Collection"},
			MITRETechniques: []string{"T1552", "T1530"},
			AffectedHosts:   cloudAffectedHosts(svc, active, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "A leaked messaging key", Sublabel: "Bypasses Entra ID", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Local access keys enabled", Sublabel: countOf(len(active), "service type", "service types"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Real-time hubs and events", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1552", Label: "Authenticate with a shared hub access key", Evidence: andList(gaps), Exploitability: 0.76},
				{From: vulnID, To: crownID, TechniqueID: "T1530", Label: "Listen to or inject real-time messages", Evidence: fmt.Sprintf("Local keys enabled across %s", countOf(len(active), "service type", "service types")), Exploitability: 0.74},
			},
			Steps:         steps,
			BreakTheChain: actions,
			DefenderKQL:   "AzureActivity\n| where TimeGenerated > ago(14d)\n| where OperationNameValue has_any (\"Microsoft.SignalRService/SignalR/listKeys\", \"Microsoft.SignalRService/webPubSub/listKeys\")\n| project TimeGenerated, OperationNameValue, ActivityStatusValue, Caller, CallerIpAddress, ResourceGroup, SubscriptionId\n| order by TimeGenerated desc",
		})
	}

	if f, ok := failed["AZ-BOT-AUTH"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "Bot service", "Bot services")
		score := 72
		sev := cloudRiskSeverity(score)
		title := agree(n, "An Azure Bot service allows local key authentication", "Azure Bot services allow local key authentication")
		entryID := "entry:cloud:azure-bot-auth"
		vulnID := "vuln:cloud:az-bot-auth"
		crownID := "crown:cloud:azure-bot-auth"
		step := "Local key authentication is enabled on one or more Azure Bot services."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			step = fmt.Sprintf("Local key authentication is enabled on %s.", names)
		case f.WrongTotal > 0:
			step = fmt.Sprintf("Local key authentication is enabled on %s in Azure.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-BOT-AUTH",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "Bot conversations, connected channels and backend integrations",
			Likelihood:      cloudLikelihood(fmt.Sprintf("Local subscription keys bypass Entra ID on %s.", names), svc),
			BusinessRisk:    "A leaked Bot service key or Direct Line secret lets attackers impersonate the bot or read user conversations without Entra ID controls.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Credential Access", "Collection"},
			MITRETechniques: []string{"T1552", "T1530"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "A leaked bot key", Sublabel: "Bypasses Entra ID", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Local bot keys enabled", Sublabel: cloudNames(f, 2, "bot", "bots"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Bot channels and messages", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1552", Label: "Authenticate with a local bot key", Evidence: f.Found, Exploitability: 0.74},
				{From: vulnID, To: crownID, TechniqueID: "T1530", Label: "Read or forge bot channel messages", Evidence: fmt.Sprintf("Local key authentication enabled on %s", names), Exploitability: 0.72},
			},
			Steps: []string{
				step,
				"An attacker recovers a local Bot service key or channel secret from scripts, logs or app settings.",
				"They call bot endpoints without Entra ID sign-in or conditional access policies.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Disable local key authentication on Azure Bot services", "cloud_config", "E8-MFA / ISM-1508"),
			},
			DefenderKQL: "AzureActivity\n| where TimeGenerated > ago(14d)\n| where OperationNameValue has_any (\"Microsoft.BotService/botServices/channels/listChannelWithKeys\", \"Microsoft.BotService/botServices/write\")\n| project TimeGenerated, OperationNameValue, ActivityStatusValue, Caller, CallerIpAddress, ResourceGroup, SubscriptionId\n| order by TimeGenerated desc",
		})
	}

	if f, ok := failed["AZ-ACS-AUTH"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "Communication Services resource", "Communication Services resources")
		score := 72
		sev := cloudRiskSeverity(score)
		title := agree(n, "An Azure Communication Services resource allows local keys", "Azure Communication Services resources allow local keys")
		entryID := "entry:cloud:azure-acs-auth"
		vulnID := "vuln:cloud:az-acs-auth"
		crownID := "crown:cloud:azure-acs-auth"
		step := "Local key authentication is enabled on one or more Azure Communication Services resources."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			step = fmt.Sprintf("Local key authentication is enabled on %s.", names)
		case f.WrongTotal > 0:
			step = fmt.Sprintf("Local key authentication is enabled on %s in Azure.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-ACS-AUTH",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "Messaging, email and voice communications",
			Likelihood:      cloudLikelihood(fmt.Sprintf("Connection strings and local keys bypass Entra ID on %s.", names), svc),
			BusinessRisk:    "A leaked Communication Services key lets attackers send spoofed emails, SMS messages or access call and chat traffic outside Entra ID.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Credential Access", "Collection"},
			MITRETechniques: []string{"T1552", "T1530"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "A leaked ACS key", Sublabel: "Bypasses Entra ID", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Local ACS keys enabled", Sublabel: cloudNames(f, 2, "resource", "resources"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Email, SMS and chat channels", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1552", Label: "Authenticate with a leaked connection string", Evidence: f.Found, Exploitability: 0.74},
				{From: vulnID, To: crownID, TechniqueID: "T1530", Label: "Send messages or inspect communication data", Evidence: fmt.Sprintf("Local key authentication enabled on %s", names), Exploitability: 0.72},
			},
			Steps: []string{
				step,
				"An attacker steals an Azure Communication Services access key or connection string.",
				"They send messages or access communication channels without Entra ID RBAC or MFA.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Disable local key authentication on Azure Communication Services", "cloud_config", "E8-MFA / ISM-1508"),
			},
			DefenderKQL: "AzureActivity\n| where TimeGenerated > ago(14d)\n| where OperationNameValue has \"Microsoft.Communication/communicationServices/listKeys\"\n| project TimeGenerated, OperationNameValue, ActivityStatusValue, Caller, CallerIpAddress, ResourceGroup, SubscriptionId\n| order by TimeGenerated desc",
		})
	}

	if f, ok := failed["AZ-AKS-RUN-COMMAND"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "AKS cluster", "AKS clusters")
		score := 80
		sev := cloudRiskSeverity(score)
		title := agree(n, "An AKS cluster leaves API server Run Command enabled", "AKS clusters leave API server Run Command enabled")
		entryID := "entry:cloud:azure-aks-run-command"
		vulnID := "vuln:cloud:az-aks-run-command"
		crownID := "crown:cloud:azure-aks-run-command"
		step := "AKS API server Run Command is enabled on one or more clusters."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			step = fmt.Sprintf("AKS API server Run Command is enabled on %s.", names)
		case f.WrongTotal > 0:
			step = fmt.Sprintf("AKS API server Run Command is enabled on %s in Azure.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-AKS-RUN-COMMAND",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "Private AKS clusters, workloads and cluster secrets",
			Likelihood:      cloudLikelihood(fmt.Sprintf("Control-plane Run Command bypasses private network isolation on %s.", names), svc),
			BusinessRisk:    "An attacker with compromised Azure control-plane permissions can execute arbitrary kubectl commands inside private clusters without VPN or jump-host access.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Initial Access", "Lateral Movement"},
			MITRETechniques: []string{"T1078.004", "T1021"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "A compromised Azure caller", Sublabel: "Control-plane access", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "AKS Run Command enabled", Sublabel: cloudNames(f, 2, "cluster", "clusters"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Private AKS workloads", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1078.004", Label: "Invoke AKS Run Command via ARM", Evidence: f.Found, Exploitability: 0.82},
				{From: vulnID, To: crownID, TechniqueID: "T1021", Label: "Execute commands inside a private cluster", Evidence: fmt.Sprintf("Run Command enabled on %s", names), Exploitability: 0.80},
			},
			Steps: []string{
				step,
				"An attacker takes over an Azure identity with AKS Run Command rights.",
				"They run kubectl commands through the Azure API server, reaching private clusters without network line of sight.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Disable API server Run Command on AKS clusters", "cloud_config", "ISM-1420"),
			},
			DefenderKQL: "AzureActivity\n| where TimeGenerated > ago(14d)\n| where OperationNameValue has \"Microsoft.ContainerService/managedClusters/runCommand/action\"\n| project TimeGenerated, OperationNameValue, ActivityStatusValue, Caller, CallerIpAddress, ResourceGroup, SubscriptionId\n| order by TimeGenerated desc",
		})
	}

	if f, ok := failed["AZ-AKS-NODE-PUBLIC-IP"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "AKS cluster", "AKS clusters")
		score := 82
		sev := cloudRiskSeverity(score)
		title := agree(n, "An AKS cluster exposes node public IP addresses to the internet", "AKS clusters expose node public IP addresses to the internet")
		entryID := "entry:cloud:azure-aks-node-pubip"
		vulnID := "vuln:cloud:az-aks-node-pubip"
		crownID := "crown:cloud:azure-aks-node-pubip"
		step := "One or more AKS node pools assign public IP addresses directly to cluster nodes."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			step = fmt.Sprintf("AKS node pools assign public IP addresses directly on %s.", names)
		case f.WrongTotal > 0:
			step = fmt.Sprintf("AKS node pools assign public IP addresses directly on %s in Azure.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-AKS-NODE-PUBLIC-IP",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "internet",
			CrownJewel:      "AKS worker nodes, containers and cluster credentials",
			Likelihood:      cloudLikelihood(fmt.Sprintf("Cluster nodes receive direct public IP addresses on %s.", names), svc),
			BusinessRisk:    "Directly exposed worker nodes can be scanned and targeted from the internet, bypassing managed load balancers and web application firewalls.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Initial Access", "Discovery"},
			MITRETechniques: []string{"T1190", "T1046"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "The internet", Sublabel: "Direct node access", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Node public IPs enabled", Sublabel: cloudNames(f, 2, "cluster", "clusters"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "AKS nodes and workloads", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1190", Label: "Probe publicly addressed AKS nodes", Evidence: f.Found, Exploitability: 0.84},
				{From: vulnID, To: crownID, TechniqueID: "T1046", Label: "Target exposed node ports and workloads", Evidence: fmt.Sprintf("Node public IPs enabled on %s", names), Exploitability: 0.80},
			},
			Steps: []string{
				step,
				"External scanners discover public IP addresses attached directly to AKS worker nodes.",
				"Attackers target node services directly, bypassing ingress controllers and perimeter WAF rules.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Disable public IP addresses on AKS node pools", "perimeter_firewall", "ISM-1416"),
			},
			DefenderKQL: "AzureActivity\n| where TimeGenerated > ago(14d)\n| where OperationNameValue has \"Microsoft.ContainerService/managedClusters/agentPools/write\"\n| project TimeGenerated, OperationNameValue, ActivityStatusValue, Caller, CallerIpAddress, ResourceGroup, SubscriptionId\n| order by TimeGenerated desc",
		})
	}

	if f, ok := failed["AZ-SYNAPSE-EXFILTRATION"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "Synapse workspace", "Synapse workspaces")
		score := 76
		sev := cloudRiskSeverity(score)
		title := agree(n, "A Synapse workspace lacks data exfiltration protection", "Synapse workspaces lack data exfiltration protection")
		entryID := "entry:cloud:azure-synapse-exfil"
		vulnID := "vuln:cloud:az-synapse-exfil"
		crownID := "crown:cloud:azure-synapse-exfil"
		step := "Managed virtual network data exfiltration protection is disabled on one or more Synapse workspaces."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			step = fmt.Sprintf("Data exfiltration protection is disabled on %s.", names)
		case f.WrongTotal > 0:
			step = fmt.Sprintf("Data exfiltration protection is disabled on %s in Azure.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-SYNAPSE-EXFILTRATION",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "Analytics warehouses, data lakes and Synapse pipelines",
			Likelihood:      cloudLikelihood(fmt.Sprintf("Outbound linking is unrestricted on %s.", names), svc),
			BusinessRisk:    "A compromised pipeline author can link the Synapse workspace to an attacker-controlled tenant or storage account and copy bulk analytics data out of Azure.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Initial Access", "Collection"},
			MITRETechniques: []string{"T1078.004", "T1530"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "A compromised Synapse user", Sublabel: "Pipeline access", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Exfiltration protection off", Sublabel: cloudNames(f, 2, "workspace", "workspaces"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Data lakes and warehouses", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1078.004", Label: "Create a linked service to an external tenant", Evidence: f.Found, Exploitability: 0.78},
				{From: vulnID, To: crownID, TechniqueID: "T1530", Label: "Copy analytics data outside approved boundaries", Evidence: fmt.Sprintf("Exfiltration protection disabled on %s", names), Exploitability: 0.76},
			},
			Steps: []string{
				step,
				"An attacker with Synapse pipeline privileges configures an outbound linked service or managed private endpoint to an external destination.",
				"Because data exfiltration protection is off, bulk warehouse data leaves the approved tenant boundary.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Enable managed virtual network data exfiltration protection on Synapse workspaces", "cloud_config", "ISM-1420"),
			},
			DefenderKQL: "AzureActivity\n| where TimeGenerated > ago(14d)\n| where OperationNameValue has \"Microsoft.Synapse/workspaces/write\"\n| project TimeGenerated, OperationNameValue, ActivityStatusValue, Caller, CallerIpAddress, ResourceGroup, SubscriptionId\n| order by TimeGenerated desc",
		})
	}

	if f, ok := failed["AZ-AKS-AZURE-POLICY"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "AKS cluster", "AKS clusters")
		score := 74
		sev := cloudRiskSeverity(score)
		title := agree(n, "An AKS cluster disables the Azure Policy admission add-on", "AKS clusters disable the Azure Policy admission add-on")
		entryID := "entry:cloud:azure-aks-policy"
		vulnID := "vuln:cloud:az-aks-policy"
		crownID := "crown:cloud:azure-aks-policy"
		step := "The Azure Policy add-on is disabled on one or more AKS clusters."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			step = fmt.Sprintf("The Azure Policy add-on is disabled on %s.", names)
		case f.WrongTotal > 0:
			step = fmt.Sprintf("The Azure Policy add-on is disabled on %s in Azure.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-AKS-AZURE-POLICY",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "AKS worker nodes and cluster workloads",
			Likelihood:      cloudLikelihood(fmt.Sprintf("Admission policy guardrails are disabled on %s.", names), svc),
			BusinessRisk:    "Without Azure Policy enforcing admission guardrails, privileged containers and host-path mounts can be deployed without restriction.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Initial Access", "Persistence"},
			MITRETechniques: []string{"T1078.004", "T1098"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "A compromised deployment identity", Sublabel: "Cluster workload rights", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Azure Policy add-on off", Sublabel: cloudNames(f, 2, "cluster", "clusters"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "AKS nodes and workloads", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1078.004", Label: "Deploy an unguarded pod specification", Evidence: f.Found, Exploitability: 0.76},
				{From: vulnID, To: crownID, TechniqueID: "T1098", Label: "Run privileged containers across nodes", Evidence: fmt.Sprintf("Azure Policy add-on disabled on %s", names), Exploitability: 0.74},
			},
			Steps: []string{
				step,
				"An attacker with deployment rights submits a privileged or host-networked container specification.",
				"Because Azure Policy admission checks are disabled, the cluster admits the risky workload.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Enable the Azure Policy add-on on AKS clusters", "cloud_config", "ISM-1420"),
			},
			DefenderKQL: "AzureActivity\n| where TimeGenerated > ago(14d)\n| where OperationNameValue has \"Microsoft.ContainerService/managedClusters/write\"\n| project TimeGenerated, OperationNameValue, ActivityStatusValue, Caller, CallerIpAddress, ResourceGroup, SubscriptionId\n| order by TimeGenerated desc",
		})
	}

	if f, ok := failed["AZ-APPINSIGHTS-AUTH"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "Application Insights component", "Application Insights components")
		score := 72
		sev := cloudRiskSeverity(score)
		title := agree(n, "An Application Insights resource allows local key ingestion", "Application Insights resources allow local key ingestion")
		entryID := "entry:cloud:azure-appinsights-auth"
		vulnID := "vuln:cloud:az-appinsights-auth"
		crownID := "crown:cloud:azure-appinsights-auth"
		step := "Local key authentication is enabled on one or more Application Insights components."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			step = fmt.Sprintf("Local key authentication is enabled on %s.", names)
		case f.WrongTotal > 0:
			step = fmt.Sprintf("Local key authentication is enabled on %s in Azure.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-APPINSIGHTS-AUTH",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "Application telemetry, alerts and operational integrity",
			Likelihood:      cloudLikelihood(fmt.Sprintf("Static instrumentation keys bypass Entra ID on %s.", names), svc),
			BusinessRisk:    "A leaked instrumentation key or connection string lets attackers flood or poison telemetry logs and trigger false alerts or hide real attacks.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Credential Access", "Defense Evasion"},
			MITRETechniques: []string{"T1552", "T1070"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "A leaked instrumentation key", Sublabel: "Bypasses Entra ID", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Local telemetry auth enabled", Sublabel: cloudNames(f, 2, "component", "components"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Monitoring telemetry and alerts", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1552", Label: "Authenticate with a leaked connection string", Evidence: f.Found, Exploitability: 0.74},
				{From: vulnID, To: crownID, TechniqueID: "T1070", Label: "Inject misleading telemetry or obscure events", Evidence: fmt.Sprintf("Local key authentication enabled on %s", names), Exploitability: 0.72},
			},
			Steps: []string{
				step,
				"An attacker extracts an instrumentation key or connection string from browser bundles, code or logs.",
				"They send forged telemetry without Entra ID authentication, obscuring investigations.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Disable local authentication on Application Insights components", "cloud_config", "E8-MFA / ISM-1508"),
			},
			DefenderKQL: "AzureActivity\n| where TimeGenerated > ago(14d)\n| where OperationNameValue has \"Microsoft.Insights/components/write\"\n| project TimeGenerated, OperationNameValue, ActivityStatusValue, Caller, CallerIpAddress, ResourceGroup, SubscriptionId\n| order by TimeGenerated desc",
		})
	}

	if f, ok := failed["AZ-MAPS-AUTH"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "Azure Maps account", "Azure Maps accounts")
		score := 72
		sev := cloudRiskSeverity(score)
		title := agree(n, "An Azure Maps account allows shared key authentication", "Azure Maps accounts allow shared key authentication")
		entryID := "entry:cloud:azure-maps-auth"
		vulnID := "vuln:cloud:az-maps-auth"
		crownID := "crown:cloud:azure-maps-auth"
		step := "Local shared key authentication is enabled on one or more Azure Maps accounts."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			step = fmt.Sprintf("Local shared key authentication is enabled on %s.", names)
		case f.WrongTotal > 0:
			step = fmt.Sprintf("Local shared key authentication is enabled on %s in Azure.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-MAPS-AUTH",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "Geospatial datasets and Azure Maps usage quota",
			Likelihood:      cloudLikelihood(fmt.Sprintf("Static subscription keys bypass Entra ID on %s.", names), svc),
			BusinessRisk:    "A leaked Azure Maps shared key lets external callers query private geospatial datasets and exhaust billed quotas outside Entra ID controls.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Credential Access", "Collection"},
			MITRETechniques: []string{"T1552", "T1530"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "A leaked Maps key", Sublabel: "Bypasses Entra ID", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Local Maps keys enabled", Sublabel: cloudNames(f, 2, "account", "accounts"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Geospatial APIs and datasets", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1552", Label: "Authenticate with a shared Maps key", Evidence: f.Found, Exploitability: 0.74},
				{From: vulnID, To: crownID, TechniqueID: "T1530", Label: "Query private geospatial data without Entra ID", Evidence: fmt.Sprintf("Local key authentication enabled on %s", names), Exploitability: 0.72},
			},
			Steps: []string{
				step,
				"An attacker recovers a static Azure Maps key from client code, scripts or build logs.",
				"They call Azure Maps APIs directly without Entra ID authentication or per-user audit trails.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Disable local key authentication on Azure Maps accounts", "cloud_config", "E8-MFA / ISM-1508"),
			},
			DefenderKQL: "AzureActivity\n| where TimeGenerated > ago(14d)\n| where OperationNameValue has \"Microsoft.Maps/accounts/listKeys\"\n| project TimeGenerated, OperationNameValue, ActivityStatusValue, Caller, CallerIpAddress, ResourceGroup, SubscriptionId\n| order by TimeGenerated desc",
		})
	}

	if f, ok := failed["AZ-VAULT-SOFTDELETE"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "Key Vault", "Key Vaults")
		score := 82
		sev := cloudRiskSeverity(score)
		title := agree(n, "An Azure Key Vault disables soft delete protection", "Azure Key Vaults disable soft delete protection")
		entryID := "entry:cloud:azure-vault-softdelete"
		vulnID := "vuln:cloud:az-vault-softdelete"
		crownID := "crown:cloud:azure-vault-softdelete"
		step := "Soft delete is disabled on one or more Azure Key Vaults."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			step = fmt.Sprintf("Soft delete is disabled on %s.", names)
		case f.WrongTotal > 0:
			step = fmt.Sprintf("Soft delete is disabled on %s in Azure.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-VAULT-SOFTDELETE",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "Production encryption keys, certificates and secrets",
			Likelihood:      cloudLikelihood(fmt.Sprintf("Deleted secrets and keys cannot be recovered on %s.", names), svc),
			BusinessRisk:    "A compromised caller can permanently destroy encryption keys, certificates and application secrets with no retention window for recovery.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Initial Access", "Defense Evasion"},
			MITRETechniques: []string{"T1078.004", "T1070"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "A compromised vault identity", Sublabel: "Key Vault delete rights", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Soft delete disabled", Sublabel: cloudNames(f, 2, "vault", "vaults"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Keys, certificates and secrets", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1078.004", Label: "Issue delete calls against a Key Vault", Evidence: f.Found, Exploitability: 0.84},
				{From: vulnID, To: crownID, TechniqueID: "T1070", Label: "Permanently destroy keys and secrets", Evidence: fmt.Sprintf("Soft delete disabled on %s", names), Exploitability: 0.82},
			},
			Steps: []string{
				step,
				"An attacker takes over an identity with Key Vault delete permissions.",
				"Because soft delete is disabled, deleted keys and secrets are lost immediately without a recovery window.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Enable soft delete and purge protection on Azure Key Vaults", "cloud_config", "E8-BK / ISM-1511"),
			},
			DefenderKQL: "AzureActivity\n| where TimeGenerated > ago(14d)\n| where OperationNameValue has_any (\"Microsoft.KeyVault/vaults/delete\", \"Microsoft.KeyVault/vaults/write\")\n| project TimeGenerated, OperationNameValue, ActivityStatusValue, Caller, CallerIpAddress, ResourceGroup, SubscriptionId\n| order by TimeGenerated desc",
		})
	}

	if f, ok := failed["AZ-ACTIVITY-ALERTS"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "subscription", "subscriptions")
		score := 76
		sev := cloudRiskSeverity(score)
		title := agree(n, "An Azure subscription lacks critical Activity Log alerts", "Azure subscriptions lack critical Activity Log alerts")
		entryID := "entry:cloud:azure-activity-alerts"
		vulnID := "vuln:cloud:az-activity-alerts"
		crownID := "crown:cloud:azure-activity-alerts"
		step := "Enabled subscription Activity Log alerts for critical policy, NSG, security solution or SQL firewall changes are missing."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			step = fmt.Sprintf("Critical Activity Log alerts are missing on %s.", names)
		case f.WrongTotal > 0:
			step = fmt.Sprintf("Critical Activity Log alerts are missing on %s in Azure.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-ACTIVITY-ALERTS",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "Azure control-plane visibility and incident response",
			Likelihood:      cloudLikelihood(fmt.Sprintf("Critical control-plane changes are not alerted on %s.", names), svc),
			BusinessRisk:    "An attacker can weaken Azure Policy, open NSG or SQL firewall rules, or disable Defender solutions without notifying security responders.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Defense Evasion", "Initial Access"},
			MITRETechniques: []string{"T1070", "T1078.004"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "A compromised admin account", Sublabel: "Unmonitored control plane", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Activity Log alerts missing", Sublabel: cloudNames(f, 2, "subscription", "subscriptions"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Security guardrails and alerting", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1070", Label: "Alter policy, firewall or security rules silently", Evidence: f.Found, Exploitability: 0.78},
				{From: vulnID, To: crownID, TechniqueID: "T1078.004", Label: "Maintain unmonitored control-plane access", Evidence: fmt.Sprintf("Activity Log alerts missing on %s", names), Exploitability: 0.76},
			},
			Steps: []string{
				step,
				"An attacker with Azure permissions weakens network security groups, SQL firewall rules or Defender settings.",
				"Without enabled Activity Log alerts wired to an action group, security teams do not receive timely warnings.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Create enabled subscription Activity Log alerts for critical Azure changes", "cloud_config", "ISM-1405"),
			},
			DefenderKQL: "AzureActivity\n| where TimeGenerated > ago(14d)\n| where OperationNameValue has_any (\"Microsoft.Insights/activityLogAlerts/delete\", \"Microsoft.Insights/activityLogAlerts/write\")\n| project TimeGenerated, OperationNameValue, ActivityStatusValue, Caller, CallerIpAddress, ResourceGroup, SubscriptionId\n| order by TimeGenerated desc",
		})
	}

	if f, ok := failed["AZ-AKS-HTTP-ROUTING"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "AKS cluster", "AKS clusters")
		score := 78
		sev := cloudRiskSeverity(score)
		title := agree(n, "An AKS cluster enables the legacy HTTP application routing add-on", "AKS clusters enable the legacy HTTP application routing add-on")
		entryID := "entry:cloud:azure-aks-http-routing"
		vulnID := "vuln:cloud:az-aks-http-routing"
		crownID := "crown:cloud:azure-aks-http-routing"
		step := "One or more AKS clusters enable the retired HTTP application routing add-on."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			step = fmt.Sprintf("The retired HTTP application routing add-on is enabled on %s.", names)
		case f.WrongTotal > 0:
			step = fmt.Sprintf("The retired HTTP application routing add-on is enabled on %s in Azure.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-AKS-HTTP-ROUTING",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "internet",
			CrownJewel:      "AKS ingress services and cluster workloads",
			Likelihood:      cloudLikelihood(fmt.Sprintf("HTTP application routing exposes ingress DNS entries on %s.", names), svc),
			BusinessRisk:    "Retired HTTP application routing automatically publishes cluster services to the internet without managed WAF or modern TLS protections.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Initial Access", "Discovery"},
			MITRETechniques: []string{"T1190", "T1046"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "The internet", Sublabel: "Public DNS and ingress", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "HTTP application routing enabled", Sublabel: cloudNames(f, 2, "AKS cluster", "AKS clusters"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "AKS workloads and services", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1190", Label: "Discover auto-published ingress hostnames", Evidence: f.Found, Exploitability: 0.80},
				{From: vulnID, To: crownID, TechniqueID: "T1046", Label: "Reach cluster workloads without WAF controls", Evidence: fmt.Sprintf("HTTP application routing enabled on %s", names), Exploitability: 0.78},
			},
			Steps: []string{
				step,
				"External callers discover auto-published DNS records created by the retired add-on.",
				"Requests reach cluster services directly without modern WAF filtering or managed TLS enforcement.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Disable the HTTP application routing add-on on AKS clusters", "cloud_config", "ISM-1416"),
			},
			DefenderKQL: "AzureActivity\n| where TimeGenerated > ago(14d)\n| where OperationNameValue has \"Microsoft.ContainerService/managedClusters/write\"\n| project TimeGenerated, OperationNameValue, ActivityStatusValue, Caller, CallerIpAddress, ResourceGroup, SubscriptionId\n| order by TimeGenerated desc",
		})
	}

	if f, ok := failed["AZ-APPCONFIG-PURGE"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "App Configuration store", "App Configuration stores")
		score := 76
		sev := cloudRiskSeverity(score)
		title := agree(n, "An App Configuration store allows immediate permanent purge", "App Configuration stores allow immediate permanent purge")
		entryID := "entry:cloud:azure-appconfig-purge"
		vulnID := "vuln:cloud:az-appconfig-purge"
		crownID := "crown:cloud:azure-appconfig-purge"
		step := "Purge protection is turned off on one or more Azure App Configuration stores."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			step = fmt.Sprintf("Purge protection is turned off on %s.", names)
		case f.WrongTotal > 0:
			step = fmt.Sprintf("Purge protection is turned off on %s in Azure.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-APPCONFIG-PURGE",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "Application configuration and feature flag state",
			Likelihood:      cloudLikelihood(fmt.Sprintf("Purge protection is turned off on %s, so deleted stores can be wiped permanently.", names), svc),
			BusinessRisk:    "An attacker or mistaken operator can delete and immediately purge configuration stores, disrupting dependent applications with no soft-delete recovery.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Initial Access", "Defense Evasion"},
			MITRETechniques: []string{"T1078.004", "T1070"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "A compromised admin account", Sublabel: "Control plane access", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Purge protection disabled", Sublabel: cloudNames(f, 2, "store", "stores"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "App Configuration stores", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1078.004", Label: "Delete an App Configuration store", Evidence: f.Found, Exploitability: 0.76},
				{From: vulnID, To: crownID, TechniqueID: "T1070", Label: "Purge deleted configuration irreversibly", Evidence: fmt.Sprintf("Purge protection off on %s", names), Exploitability: 0.74},
			},
			Steps: []string{
				step,
				"An attacker with control-plane permissions deletes an App Configuration store.",
				"Because purge protection is off, they permanently purge the store during the retention window and block recovery.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Enable purge protection on Azure App Configuration stores", "cloud_config", "ISM-1511"),
			},
			DefenderKQL: "AzureActivity\n| where TimeGenerated > ago(14d)\n| where OperationNameValue has_any (\"Microsoft.AppConfiguration/configurationStores/delete\", \"Microsoft.AppConfiguration/deletedConfigurationStores/purge/action\")\n| project TimeGenerated, OperationNameValue, ActivityStatusValue, Caller, CallerIpAddress, ResourceGroup, SubscriptionId\n| order by TimeGenerated desc",
		})
	}

	if f, ok := failed["AZ-KUSTO-OUTBOUND"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "Data Explorer cluster", "Data Explorer clusters")
		score := 74
		sev := cloudRiskSeverity(score)
		title := agree(n, "An Azure Data Explorer cluster allows unrestricted outbound access", "Azure Data Explorer clusters allow unrestricted outbound access")
		entryID := "entry:cloud:azure-kusto-outbound"
		vulnID := "vuln:cloud:az-kusto-outbound"
		crownID := "crown:cloud:azure-kusto-outbound"
		step := "Outbound network access is unrestricted on one or more Azure Data Explorer clusters."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			step = fmt.Sprintf("Outbound network access is unrestricted on %s.", names)
		case f.WrongTotal > 0:
			step = fmt.Sprintf("Outbound network access is unrestricted on %s in Azure.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-KUSTO-OUTBOUND",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "Analytics and telemetry data in Azure Data Explorer",
			Likelihood:      cloudLikelihood(fmt.Sprintf("Unrestricted egress is permitted from %s.", names), svc),
			BusinessRisk:    "An attacker who runs queries or external plugins inside the cluster can exfiltrate analytics and log datasets directly to external endpoints.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Initial Access", "Collection"},
			MITRETechniques: []string{"T1078.004", "T1530"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "A compromised cluster identity", Sublabel: "Query or admin access", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Unrestricted outbound access", Sublabel: cloudNames(f, 2, "cluster", "clusters"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Data Explorer datasets", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1078.004", Label: "Run outbound query or external call", Evidence: f.Found, Exploitability: 0.74},
				{From: vulnID, To: crownID, TechniqueID: "T1530", Label: "Exfiltrate data to external hosts", Evidence: fmt.Sprintf("Outbound access unrestricted on %s", names), Exploitability: 0.72},
			},
			Steps: []string{
				step,
				"An attacker with query or management rights invokes an external call or export from the cluster.",
				"Because outbound network access is not restricted, data leaves the cluster to arbitrary external destinations.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Restrict outbound network access on Azure Data Explorer clusters", "cloud_config", "ISM-1181"),
			},
			DefenderKQL: "AzureActivity\n| where TimeGenerated > ago(14d)\n| where OperationNameValue has \"Microsoft.Kusto/clusters/write\"\n| project TimeGenerated, OperationNameValue, ActivityStatusValue, Caller, CallerIpAddress, ResourceGroup, SubscriptionId\n| order by TimeGenerated desc",
		})
	}

	if f, ok := failed["AZ-AKS-AUTO-UPGRADE"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "AKS cluster", "AKS clusters")
		score := 76
		sev := cloudRiskSeverity(score)
		title := agree(n, "An AKS cluster disables automatic Kubernetes upgrades", "AKS clusters disable automatic Kubernetes upgrades")
		entryID := "entry:cloud:azure-aks-auto-upgrade"
		vulnID := "vuln:cloud:az-aks-auto-upgrade"
		crownID := "crown:cloud:azure-aks-auto-upgrade"
		step := "Automatic upgrade channels are turned off on one or more AKS clusters."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			step = fmt.Sprintf("Automatic upgrade channels are turned off on %s.", names)
		case f.WrongTotal > 0:
			step = fmt.Sprintf("Automatic upgrade channels are turned off on %s in Azure.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-AKS-AUTO-UPGRADE",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "AKS control plane and cluster workloads",
			Likelihood:      cloudLikelihood(fmt.Sprintf("Automatic upgrades are turned off on %s, leaving nodes and Kubernetes components unpatched.", names), svc),
			BusinessRisk:    "Unpatched Kubernetes control planes and node images expose cluster workloads to publicly known privilege escalation and container escape flaws.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Initial Access", "Privilege Escalation"},
			MITRETechniques: []string{"T1190", "T1078.004"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "A known Kubernetes flaw", Sublabel: "Unpatched cluster version", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Auto-upgrade disabled", Sublabel: cloudNames(f, 2, "AKS cluster", "AKS clusters"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "AKS workloads and secrets", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1190", Label: "Target stale Kubernetes or node images", Evidence: f.Found, Exploitability: 0.76},
				{From: vulnID, To: crownID, TechniqueID: "T1078.004", Label: "Escalate inside cluster workloads", Evidence: fmt.Sprintf("Auto-upgrade disabled on %s", names), Exploitability: 0.74},
			},
			Steps: []string{
				step,
				"Clusters fall behind supported Kubernetes security releases and node image patches.",
				"An attacker exploits a known flaw in a workload or runtime component to reach cluster secrets.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Enable an automatic upgrade channel on AKS clusters", "cloud_config", "E8-OS / ISM-1698"),
			},
			DefenderKQL: "AzureActivity\n| where TimeGenerated > ago(14d)\n| where OperationNameValue has \"Microsoft.ContainerService/managedClusters/write\"\n| project TimeGenerated, OperationNameValue, ActivityStatusValue, Caller, CallerIpAddress, ResourceGroup, SubscriptionId\n| order by TimeGenerated desc",
		})
	}

	if f, ok := failed["AZ-LOGS-RETENTION"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "Log Analytics workspace", "Log Analytics workspaces")
		score := 74
		sev := cloudRiskSeverity(score)
		title := agree(n, "A Log Analytics workspace retains logs for under 90 days", "Log Analytics workspaces retain logs for under 90 days")
		entryID := "entry:cloud:azure-logs-retention"
		vulnID := "vuln:cloud:az-logs-retention"
		crownID := "crown:cloud:azure-logs-retention"
		step := "Log retention is set below 90 days on one or more Log Analytics workspaces."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			step = fmt.Sprintf("Log retention is set below 90 days on %s.", names)
		case f.WrongTotal > 0:
			step = fmt.Sprintf("Log retention is set below 90 days on %s in Azure.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-LOGS-RETENTION",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "Forensic audit trail and incident investigation evidence",
			Likelihood:      cloudLikelihood(fmt.Sprintf("Security logs expire early on %s.", names), svc),
			BusinessRisk:    "Intrusions discovered weeks after initial access lose critical evidence, hindering containment, scoping and regulatory reporting.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Defense Evasion", "Initial Access"},
			MITRETechniques: []string{"T1070", "T1078.004"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "A lingering intrusion", Sublabel: "Short audit retention", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Retention under 90 days", Sublabel: cloudNames(f, 2, "workspace", "workspaces"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Investigation logs", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1070", Label: "Evade review as early logs age out", Evidence: f.Found, Exploitability: 0.74},
				{From: vulnID, To: crownID, TechniqueID: "T1078.004", Label: "Hide initial access path during response", Evidence: fmt.Sprintf("Retention under 90 days on %s", names), Exploitability: 0.72},
			},
			Steps: []string{
				step,
				"An attacker maintains quiet access while initial sign-in and resource change logs expire.",
				"During incident response, responders lack the historical telemetry needed to confirm scope.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Increase Log Analytics workspace retention to at least 90 days", "cloud_config", "ISM-1405"),
			},
			DefenderKQL: "AzureActivity\n| where TimeGenerated > ago(14d)\n| where OperationNameValue has \"Microsoft.OperationalInsights/workspaces/write\"\n| project TimeGenerated, OperationNameValue, ActivityStatusValue, Caller, CallerIpAddress, ResourceGroup, SubscriptionId\n| order by TimeGenerated desc",
		})
	}

	if f, ok := failed["AZ-DEFENDER-ARM"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "subscription", "subscriptions")
		score := 78
		sev := cloudRiskSeverity(score)
		title := agree(n, "An Azure subscription turns off Defender for Resource Manager", "Azure subscriptions turn off Defender for Resource Manager")
		entryID := "entry:cloud:azure-defender-arm"
		vulnID := "vuln:cloud:az-defender-arm"
		crownID := "crown:cloud:azure-defender-arm"
		step := "Microsoft Defender for Resource Manager is turned off on one or more subscriptions."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			step = fmt.Sprintf("Defender for Resource Manager is turned off on %s.", names)
		case f.WrongTotal > 0:
			step = fmt.Sprintf("Defender for Resource Manager is turned off on %s in Azure.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-DEFENDER-ARM",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "Azure control plane and role assignments",
			Likelihood:      cloudLikelihood(fmt.Sprintf("Control-plane threat detection is disabled on %s.", names), svc),
			BusinessRisk:    "Suspicious resource deletions, mass role grants or malicious template deployments execute without Defender for Resource Manager alerts.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Initial Access", "Privilege Escalation"},
			MITRETechniques: []string{"T1078.004", "T1098"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "A compromised Azure account", Sublabel: "Unmonitored control plane", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Defender for ARM disabled", Sublabel: cloudNames(f, 2, "subscription", "subscriptions"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Subscriptions and IAM", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1078.004", Label: "Call Azure Resource Manager APIs", Evidence: f.Found, Exploitability: 0.78},
				{From: vulnID, To: crownID, TechniqueID: "T1098", Label: "Grant roles or delete resources undetected", Evidence: fmt.Sprintf("Defender for ARM disabled on %s", names), Exploitability: 0.76},
			},
			Steps: []string{
				step,
				"An attacker with valid Azure credentials modifies role assignments or deploys rogue resources.",
				"Because Defender for Resource Manager is off, anomalous management-plane activity raises no Defender alert.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Enable Defender for Resource Manager on Azure subscriptions", "cloud_config", "ISM-1405"),
			},
			DefenderKQL: "AzureActivity\n| where TimeGenerated > ago(14d)\n| where OperationNameValue has \"Microsoft.Security/pricings/write\"\n| project TimeGenerated, OperationNameValue, ActivityStatusValue, Caller, CallerIpAddress, ResourceGroup, SubscriptionId\n| order by TimeGenerated desc",
		})
	}

	if f, ok := failed["AZ-DEFENDER-CSPM"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "subscription", "subscriptions")
		score := 76
		sev := cloudRiskSeverity(score)
		title := agree(n, "An Azure subscription lacks Defender CSPM protection", "Azure subscriptions lack Defender CSPM protection")
		entryID := "entry:cloud:azure-defender-cspm"
		vulnID := "vuln:cloud:az-defender-cspm"
		crownID := "crown:cloud:azure-defender-cspm"
		step := "Defender Cloud Security Posture Management (CloudPosture) is on the Free tier on one or more subscriptions."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			step = fmt.Sprintf("Defender CSPM is not enabled on %s.", names)
		case f.WrongTotal > 0:
			step = fmt.Sprintf("Defender CSPM is not enabled on %s in Azure.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-DEFENDER-CSPM",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "Cloud posture visibility and attack-path detection",
			Likelihood:      cloudLikelihood(fmt.Sprintf("Standard Defender CSPM scanning is disabled on %s.", names), svc),
			BusinessRisk:    "Without Standard CloudPosture, toxic combinations, agentless vulnerability scans and data-aware risks remain hidden across subscriptions.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Initial Access", "Defense Evasion"},
			MITRETechniques: []string{"T1078.004", "T1070"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "Hidden cloud misconfigurations", Sublabel: "Free tier CSPM", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Defender CSPM disabled", Sublabel: cloudNames(f, 2, "subscription", "subscriptions"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Azure workloads and data", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1078.004", Label: "Abuse undetected posture gaps", Evidence: f.Found, Exploitability: 0.76},
				{From: vulnID, To: crownID, TechniqueID: "T1070", Label: "Move through unmapped attack paths", Evidence: fmt.Sprintf("Defender CSPM disabled on %s", names), Exploitability: 0.74},
			},
			Steps: []string{
				step,
				"Exposure paths linking public resources, over-privileged identities and sensitive data go undetected.",
				"An attacker chains those misconfigurations without triggering CSPM attack-path alerts.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Enable Standard Defender CSPM on Azure subscriptions", "cloud_config", "CIS-AZURE-3"),
			},
			DefenderKQL: "AzureActivity\n| where TimeGenerated > ago(14d)\n| where OperationNameValue has \"Microsoft.Security/pricings/write\"\n| project TimeGenerated, OperationNameValue, ActivityStatusValue, Caller, CallerIpAddress, ResourceGroup, SubscriptionId\n| order by TimeGenerated desc",
		})
	}

	if f, ok := failed["AZ-DEFENDER-CONTACTS"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "subscription", "subscriptions")
		score := 74
		sev := cloudRiskSeverity(score)
		title := agree(n, "An Azure subscription lacks Defender security contact alerts", "Azure subscriptions lack Defender security contact alerts")
		entryID := "entry:cloud:azure-defender-contacts"
		vulnID := "vuln:cloud:az-defender-contacts"
		crownID := "crown:cloud:azure-defender-contacts"
		step := "Defender for Cloud security contact email notifications are missing or disabled on one or more subscriptions."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			step = fmt.Sprintf("Defender security contact notifications are disabled on %s.", names)
		case f.WrongTotal > 0:
			step = fmt.Sprintf("Defender security contact notifications are disabled on %s in Azure.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-DEFENDER-CONTACTS",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "Timely security alert triage and response",
			Likelihood:      cloudLikelihood(fmt.Sprintf("Security alerts are not emailed to responders on %s.", names), svc),
			BusinessRisk:    "High-severity Defender alerts and compromise notifications can sit unnoticed while an attacker expands access.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Defense Evasion", "Initial Access"},
			MITRETechniques: []string{"T1070", "T1078.004"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "An active security alert", Sublabel: "No email notification", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Security contacts disabled", Sublabel: cloudNames(f, 2, "subscription", "subscriptions"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Incident response visibility", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1070", Label: "Operate without alerting responders", Evidence: f.Found, Exploitability: 0.74},
				{From: vulnID, To: crownID, TechniqueID: "T1078.004", Label: "Extend dwell time in the subscription", Evidence: fmt.Sprintf("Security contacts missing on %s", names), Exploitability: 0.72},
			},
			Steps: []string{
				step,
				"Defender for Cloud raises a high-severity alert or compromise warning.",
				"Because no monitored contact email or role notification is enabled, responders do not see it promptly.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Configure enabled Defender for Cloud security contact notifications", "cloud_config", "ISM-1405"),
			},
			DefenderKQL: "AzureActivity\n| where TimeGenerated > ago(14d)\n| where OperationNameValue has_any (\"Microsoft.Security/securityContacts/write\", \"Microsoft.Security/securityContacts/delete\")\n| project TimeGenerated, OperationNameValue, ActivityStatusValue, Caller, CallerIpAddress, ResourceGroup, SubscriptionId\n| order by TimeGenerated desc",
		})
	}

	if f, ok := failed["AZ-AKS-NODE-OS-UPGRADE"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "AKS cluster", "AKS clusters")
		score := 76
		sev := cloudRiskSeverity(score)
		title := agree(n, "An AKS cluster leaves node OS upgrades disabled or unmanaged", "AKS clusters leave node OS upgrades disabled or unmanaged")
		entryID := "entry:cloud:azure-aks-node-os-upgrade"
		vulnID := "vuln:cloud:az-aks-node-os-upgrade"
		crownID := "crown:cloud:azure-aks-node-os-upgrade"
		step := "Managed node OS upgrade channels are set to None or Unmanaged on one or more AKS clusters."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			step = fmt.Sprintf("Managed node OS upgrade channels are disabled or unmanaged on %s.", names)
		case f.WrongTotal > 0:
			step = fmt.Sprintf("Managed node OS upgrade channels are disabled or unmanaged on %s in Azure.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-AKS-NODE-OS-UPGRADE",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "AKS cluster nodes and hosted workloads",
			Likelihood:      cloudLikelihood(fmt.Sprintf("Node operating system images are not automatically patched on %s.", names), svc),
			BusinessRisk:    "Unpatched kernel and OS packages on AKS nodes increase the chance of container escape and lateral movement across hosted workloads.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Initial Access", "Privilege Escalation"},
			MITRETechniques: []string{"T1190", "T1078.004"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "A known OS or kernel flaw", Sublabel: "Stale node image", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Node OS upgrade disabled", Sublabel: cloudNames(f, 2, "AKS cluster", "AKS clusters"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "AKS nodes and workloads", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1190", Label: "Exploit an unpatched node OS package", Evidence: f.Found, Exploitability: 0.76},
				{From: vulnID, To: crownID, TechniqueID: "T1078.004", Label: "Escalate from node to cluster workloads", Evidence: fmt.Sprintf("Node OS upgrades disabled or unmanaged on %s", names), Exploitability: 0.74},
			},
			Steps: []string{
				step,
				"Underlying Linux node images miss scheduled security patches and kernel updates.",
				"An attacker exploits a known host flaw to break out of a workload or read node credentials.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Enable NodeImage or SecurityPatch node OS upgrades on AKS clusters", "cloud_config", "E8-OS / ISM-1698"),
			},
			DefenderKQL: "AzureActivity\n| where TimeGenerated > ago(14d)\n| where OperationNameValue has \"Microsoft.ContainerService/managedClusters/write\"\n| project TimeGenerated, OperationNameValue, ActivityStatusValue, Caller, CallerIpAddress, ResourceGroup, SubscriptionId\n| order by TimeGenerated desc",
		})
	}

	if f, ok := failed["AZ-AKS-IMAGE-CLEANER"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "AKS cluster", "AKS clusters")
		score := 74
		sev := cloudRiskSeverity(score)
		title := agree(n, "An AKS cluster retains stale container images on nodes", "AKS clusters retain stale container images on nodes")
		entryID := "entry:cloud:azure-aks-image-cleaner"
		vulnID := "vuln:cloud:az-aks-image-cleaner"
		crownID := "crown:cloud:azure-aks-image-cleaner"
		step := "AKS Image Cleaner is disabled on one or more clusters."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			step = fmt.Sprintf("AKS Image Cleaner is disabled on %s.", names)
		case f.WrongTotal > 0:
			step = fmt.Sprintf("AKS Image Cleaner is disabled on %s in Azure.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-AKS-IMAGE-CLEANER",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "AKS node integrity and container runtime",
			Likelihood:      cloudLikelihood(fmt.Sprintf("Unused legacy container images remain cached on nodes in %s.", names), svc),
			BusinessRisk:    "Retired images carrying known CVEs stay cached on AKS nodes, keeping unnecessary vulnerable binaries available on disk.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Initial Access", "Defense Evasion"},
			MITRETechniques: []string{"T1190", "T1078.004"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "Cached vulnerable image", Sublabel: "Image Cleaner off", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Stale images left on nodes", Sublabel: cloudNames(f, 2, "AKS cluster", "AKS clusters"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "AKS node runtime", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1190", Label: "Leave deprecated vulnerable layers on disk", Evidence: f.Found, Exploitability: 0.74},
				{From: vulnID, To: crownID, TechniqueID: "T1078.004", Label: "Reuse stale image binaries after compromise", Evidence: fmt.Sprintf("Image Cleaner disabled on %s", names), Exploitability: 0.72},
			},
			Steps: []string{
				step,
				"Replaced container images remain cached on cluster nodes instead of being pruned automatically.",
				"Vulnerability findings persist and attackers on a node can access retired vulnerable layers.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Enable AKS Image Cleaner to remove stale container images", "cloud_config", "E8-PA / ISM-1698"),
			},
			DefenderKQL: "AzureActivity\n| where TimeGenerated > ago(14d)\n| where OperationNameValue has \"Microsoft.ContainerService/managedClusters/write\"\n| project TimeGenerated, OperationNameValue, ActivityStatusValue, Caller, CallerIpAddress, ResourceGroup, SubscriptionId\n| order by TimeGenerated desc",
		})
	}

	if f, ok := failed["AZ-COSMOS-CONTINUOUS-BACKUP"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "Cosmos DB account", "Cosmos DB accounts")
		score := 74
		sev := cloudRiskSeverity(score)
		title := agree(n, "A Cosmos DB account lacks continuous point-in-time backup", "Cosmos DB accounts lack continuous point-in-time backup")
		entryID := "entry:cloud:azure-cosmos-backup"
		vulnID := "vuln:cloud:az-cosmos-backup"
		crownID := "crown:cloud:azure-cosmos-backup"
		step := "Periodic backups are still configured instead of continuous backup on one or more Cosmos DB accounts."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			step = fmt.Sprintf("Continuous backup is not enabled on %s.", names)
		case f.WrongTotal > 0:
			step = fmt.Sprintf("Continuous backup is not enabled on %s in Azure.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-COSMOS-BACKUP",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "Application database records in Cosmos DB",
			Likelihood:      cloudLikelihood(fmt.Sprintf("Only periodic backup snapshots protect %s.", names), svc),
			BusinessRisk:    "Accidental deletion, corruption or ransomware tampering between periodic snapshots causes permanent data loss.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Impact", "Defense Evasion"},
			MITRETechniques: []string{"T1486", "T1070"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "Destructive write or delete", Sublabel: "Periodic backup gap", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "No continuous backup", Sublabel: cloudNames(f, 2, "account", "accounts"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Cosmos DB data", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1486", Label: "Corrupt or drop containers between snapshots", Evidence: f.Found, Exploitability: 0.74},
				{From: vulnID, To: crownID, TechniqueID: "T1070", Label: "Prevent instant point-in-time recovery", Evidence: fmt.Sprintf("Continuous backup missing on %s", names), Exploitability: 0.72},
			},
			Steps: []string{
				step,
				"An attacker or mistaken change deletes or encrypts Cosmos DB data between periodic backups.",
				"Because continuous point-in-time backup is off, recent writes cannot be restored to the exact second before the event.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Enable continuous point-in-time backup on Cosmos DB accounts", "cloud_config", "E8-B / ISM-1511"),
			},
			DefenderKQL: "AzureActivity\n| where TimeGenerated > ago(14d)\n| where OperationNameValue has \"Microsoft.DocumentDB/databaseAccounts/write\"\n| project TimeGenerated, OperationNameValue, ActivityStatusValue, Caller, CallerIpAddress, ResourceGroup, SubscriptionId\n| order by TimeGenerated desc",
		})
	}

	fMDE, hasMDE := failed["AZ-DEFENDER-MDE"]
	fMDA, hasMDA := failed["AZ-DEFENDER-MDA"]
	if hasMDE || hasMDA {
		var active []cloud.Finding
		var gaps, steps []string
		var actions []RemediationAction
		blast := 0
		if hasMDE {
			active = append(active, fMDE)
			blast += maxInt(cloudCount(fMDE), 1)
			names := cloudNames(fMDE, 3, "subscription", "subscriptions")
			steps = append(steps, fmt.Sprintf("Defender for Endpoint integration (WDATP) is turned off on %s.", names))
			gaps = append(gaps, cloudGapPhrase(fMDE.Problem))
			actions = append(actions, cloudAction(cloud.Azure, fMDE, "Enable Defender for Endpoint integration on Azure subscriptions", "cloud_config", "CIS-AZURE-3 / ISM-1405"))
		}
		if hasMDA {
			active = append(active, fMDA)
			blast += maxInt(cloudCount(fMDA), 1)
			names := cloudNames(fMDA, 3, "subscription", "subscriptions")
			steps = append(steps, fmt.Sprintf("Defender for Cloud Apps integration (MCAS) is turned off on %s.", names))
			gaps = append(gaps, cloudGapPhrase(fMDA.Problem))
			actions = append(actions, cloudAction(cloud.Azure, fMDA, "Enable Defender for Cloud Apps integration on Azure subscriptions", "cloud_config", "CIS-AZURE-3 / ISM-1405"))
		}
		score := 76
		sev := cloudRiskSeverity(score)
		entryID := "entry:cloud:azure-defender-integrations"
		vulnID := "vuln:cloud:az-defender-integrations"
		crownID := "crown:cloud:azure-defender-integrations"
		steps = append(steps,
			"Cross-domain signals between Azure subscriptions, endpoints and cloud apps are not correlated automatically.",
			"An attacker pivoting from an endpoint or cloud session into Azure control-plane APIs draws fewer unified alerts.",
		)
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-DEFENDER-INTEGRATIONS",
			Title:           "Azure subscriptions disable Defender security integrations",
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "Cross-domain threat detection and server onboarding",
			Likelihood:      cloudLikelihood(fmt.Sprintf("In Azure, %s.", andList(gaps)), svc),
			BusinessRisk:    "Disabled WDATP or MCAS integrations leave blind spots across compromised servers, cloud app sessions and Azure Resource Manager activity.",
			BlastRadius:     blast,
			MITRETactics:    []string{"Defense Evasion", "Initial Access"},
			MITRETechniques: []string{"T1070", "T1078.004"},
			AffectedHosts:   cloudAffectedHosts(svc, active, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "A cross-domain intrusion", Sublabel: "Uncorrelated telemetry", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Defender integrations disabled", Sublabel: countOf(len(active), "integration", "integrations"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Azure and endpoint detections", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1070", Label: "Evade correlated endpoint and cloud app alerts", Evidence: andList(gaps), Exploitability: 0.76},
				{From: vulnID, To: crownID, TechniqueID: "T1078.004", Label: "Pivot across workloads undetected", Evidence: fmt.Sprintf("Defender integrations missing across %s", countOf(len(active), "setting", "settings")), Exploitability: 0.74},
			},
			Steps:         steps,
			BreakTheChain: actions,
			DefenderKQL:   "AzureActivity\n| where TimeGenerated > ago(14d)\n| where OperationNameValue has \"Microsoft.Security/settings/write\"\n| project TimeGenerated, OperationNameValue, ActivityStatusValue, Caller, CallerIpAddress, ResourceGroup, SubscriptionId\n| order by TimeGenerated desc",
		})
	}

	if f, ok := failed["AZ-BASTION-SHAREABLE-LINK"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "Bastion host", "Bastion hosts")
		score := 82
		sev := cloudRiskSeverity(score)
		title := agree(n, "An Azure Bastion host exposes shareable RDP or SSH links", "Azure Bastion hosts expose shareable RDP or SSH links")
		entryID := "entry:cloud:azure-bastion-link"
		vulnID := "vuln:cloud:az-bastion-link"
		crownID := "crown:cloud:azure-bastion-link"
		step := "Shareable links are enabled on one or more Azure Bastion hosts."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			step = fmt.Sprintf("Shareable links are enabled on %s.", names)
		case f.WrongTotal > 0:
			step = fmt.Sprintf("Shareable links are enabled on %s in Azure.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-BASTION-LINK",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "internet",
			CrownJewel:      "Internal virtual machines behind Azure Bastion",
			Likelihood:      cloudLikelihood(fmt.Sprintf("Anyone holding a shareable link can open remote access via %s.", names), svc),
			BusinessRisk:    "Leaked or forwarded Bastion links expose private virtual machines to remote desktop or SSH access from the internet without Azure portal sign-in.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Initial Access", "Lateral Movement"},
			MITRETechniques: []string{"T1133", "T1021"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "The internet", Sublabel: "Shareable Bastion URL", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Shareable links enabled", Sublabel: cloudNames(f, 2, "Bastion host", "Bastion hosts"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Private Azure virtual machines", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1133", Label: "Connect using a shareable Bastion link", Evidence: f.Found, Exploitability: 0.84},
				{From: vulnID, To: crownID, TechniqueID: "T1021", Label: "Open RDP or SSH into internal hosts", Evidence: fmt.Sprintf("Shareable links enabled on %s", names), Exploitability: 0.82},
			},
			Steps: []string{
				step,
				"An external attacker obtains or reuses a forwarded Bastion shareable link.",
				"They connect directly to internal virtual machines over RDP or SSH without passing Azure portal Conditional Access.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Disable shareable links on Azure Bastion hosts", "cloud_config", "ISM-1416"),
			},
			DefenderKQL: "AzureActivity\n| where TimeGenerated > ago(14d)\n| where OperationNameValue has_any (\"Microsoft.Network/bastionHosts/write\", \"Microsoft.Network/bastionHosts/createShareableLinks\")\n| project TimeGenerated, OperationNameValue, ActivityStatusValue, Caller, CallerIpAddress, ResourceGroup, SubscriptionId\n| order by TimeGenerated desc",
		})
	}

	if f, ok := failed["AZ-VM-LINUX-PATCH-MODE"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "Linux virtual machine", "Linux virtual machines")
		score := 76
		sev := cloudRiskSeverity(score)
		title := agree(n, "A Linux virtual machine skips automatic platform patching", "Linux virtual machines skip automatic platform patching")
		entryID := "entry:cloud:azure-vm-linux-patch"
		vulnID := "vuln:cloud:az-vm-linux-patch"
		crownID := "crown:cloud:azure-vm-linux-patch"
		step := "OS patching is left on ImageDefault instead of AutomaticByPlatform on one or more Linux virtual machines."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			step = fmt.Sprintf("Automatic platform patching is not enabled on %s.", names)
		case f.WrongTotal > 0:
			step = fmt.Sprintf("Automatic platform patching is not enabled on %s in Azure.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-VM-LINUX-PATCH",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "Linux server workloads and host credentials",
			Likelihood:      cloudLikelihood(fmt.Sprintf("Platform-managed OS patching is off on %s.", names), svc),
			BusinessRisk:    "Unpatched Linux kernels and packages expose virtual machines to known privilege escalation and remote code execution flaws.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Initial Access", "Privilege Escalation"},
			MITRETechniques: []string{"T1190", "T1078.004"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "An unpatched Linux package", Sublabel: "ImageDefault patch mode", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "No platform auto-patching", Sublabel: cloudNames(f, 2, "VM", "VMs"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Linux servers and data", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1190", Label: "Target overdue Linux security updates", Evidence: f.Found, Exploitability: 0.76},
				{From: vulnID, To: crownID, TechniqueID: "T1078.004", Label: "Compromise host workloads and managed identity", Evidence: fmt.Sprintf("Automatic platform patching off on %s", names), Exploitability: 0.74},
			},
			Steps: []string{
				step,
				"Linux hosts miss timely critical kernel and library patches unless managed separately.",
				"An attacker exploits a known flaw to gain shell access or read managed identity tokens.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Enable AutomaticByPlatform patching on Linux virtual machines", "cloud_config", "E8-OS / ISM-1698"),
			},
			DefenderKQL: "AzureActivity\n| where TimeGenerated > ago(14d)\n| where OperationNameValue has \"Microsoft.Compute/virtualMachines/write\"\n| project TimeGenerated, OperationNameValue, ActivityStatusValue, Caller, CallerIpAddress, ResourceGroup, SubscriptionId\n| order by TimeGenerated desc",
		})
	}

	if f, ok := failed["AZ-VM-MANAGED-DISK"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "virtual machine", "virtual machines")
		score := 74
		sev := cloudRiskSeverity(score)
		title := agree(n, "A virtual machine runs an unmanaged blob VHD OS disk", "Virtual machines run unmanaged blob VHD OS disks")
		entryID := "entry:cloud:azure-vm-unmanaged-disk"
		vulnID := "vuln:cloud:az-vm-unmanaged-disk"
		crownID := "crown:cloud:azure-vm-unmanaged-disk"
		step := "One or more Azure virtual machines still store their OS disk as an unmanaged blob VHD."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			step = fmt.Sprintf("Unmanaged blob VHD OS disks are attached to %s.", names)
		case f.WrongTotal > 0:
			step = fmt.Sprintf("Unmanaged blob VHD OS disks are attached to %s in Azure.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-VM-UNMANAGED-DISK",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "Virtual machine OS disk contents and local secrets",
			Likelihood:      cloudLikelihood(fmt.Sprintf("Unmanaged storage blobs back the OS disks on %s.", names), svc),
			BusinessRisk:    "Unmanaged VHDs bypass managed disk Azure RBAC, private export policies and Entra ID data-access checks.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Collection", "Initial Access"},
			MITRETechniques: []string{"T1530", "T1078.004"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "Storage account access", Sublabel: "Unmanaged VHD blob", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Unmanaged OS disk", Sublabel: cloudNames(f, 2, "VM", "VMs"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "VM OS disk images", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1078.004", Label: "Access VHD through legacy storage keys", Evidence: f.Found, Exploitability: 0.74},
				{From: vulnID, To: crownID, TechniqueID: "T1530", Label: "Copy OS disk image and extract secrets", Evidence: fmt.Sprintf("Unmanaged OS disks on %s", names), Exploitability: 0.72},
			},
			Steps: []string{
				step,
				"Because the disk lives as a page blob in a storage account, it lacks managed disk RBAC and Entra ID export checks.",
				"An attacker with storage access downloads or copies the OS disk image offline.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Convert unmanaged virtual machine OS disks to Azure managed disks", "cloud_config", "ISM-1420"),
			},
			DefenderKQL: "AzureActivity\n| where TimeGenerated > ago(14d)\n| where OperationNameValue has \"Microsoft.Compute/virtualMachines/write\"\n| project TimeGenerated, OperationNameValue, ActivityStatusValue, Caller, CallerIpAddress, ResourceGroup, SubscriptionId\n| order by TimeGenerated desc",
		})
	}

	if f, ok := failed["AZ-STORAGE-OAUTH"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "storage account", "storage accounts")
		score := 72
		sev := cloudRiskSeverity(score)
		title := agree(n, "An Azure storage account defaults to shared key sign-in", "Azure storage accounts default to shared key sign-in")
		entryID := "entry:cloud:azure-storage-oauth"
		vulnID := "vuln:cloud:az-storage-oauth"
		crownID := "crown:cloud:azure-storage-oauth"
		step := "One or more Azure storage accounts default to shared key authorisation instead of Microsoft Entra ID."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			step = fmt.Sprintf("Default authorisation falls back to shared keys on %s.", names)
		case f.WrongTotal > 0:
			step = fmt.Sprintf("Default authorisation falls back to shared keys on %s in Azure.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-STORAGE-OAUTH",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "Blobs, files and records in Azure Storage",
			Likelihood:      cloudLikelihood(fmt.Sprintf("Portal workflows default to shared keys instead of Entra ID on %s.", names), svc),
			BusinessRisk:    "Defaulting to shared key authorisation encourages long-lived key usage without per-user Entra ID audit trails or Conditional Access.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Credential Access", "Collection"},
			MITRETechniques: []string{"T1552", "T1530"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "A leaked storage access key", Sublabel: "Default shared key flow", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Shared key default enabled", Sublabel: cloudNames(f, 2, "account", "accounts"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Azure Storage data", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1552", Label: "Reuse a shared account key without Entra ID checks", Evidence: f.Found, Exploitability: 0.76},
				{From: vulnID, To: crownID, TechniqueID: "T1530", Label: "Read or copy stored blobs and files", Evidence: fmt.Sprintf("Shared key default on %s", names), Exploitability: 0.74},
			},
			Steps: []string{
				step,
				"Operators and scripts continue using account keys instead of Entra ID role assignments.",
				"An attacker with a copied key reads or alters data without triggering user MFA or Conditional Access.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Set Azure storage accounts to default to Microsoft Entra ID authorisation", "cloud_config", "CIS-AZURE-7 / ISM-1508"),
			},
			DefenderKQL: "AzureActivity\n| where TimeGenerated > ago(14d)\n| where OperationNameValue has \"Microsoft.Storage/storageAccounts/listKeys\"\n| project TimeGenerated, OperationNameValue, ActivityStatusValue, Caller, CallerIpAddress, ResourceGroup, SubscriptionId\n| order by TimeGenerated desc",
		})
	}

	fPGMySQL, hasPGMySQL := failed["AZ-PGMYSQL-BACKUP"]
	fGeo, hasGeo := failed["AZ-OSSDB-GEO-BACKUP"]
	if hasPGMySQL || hasGeo {
		var active []cloud.Finding
		var gaps, steps []string
		var actions []RemediationAction
		blast := 0
		if hasPGMySQL {
			active = append(active, fPGMySQL)
			blast += maxInt(cloudCount(fPGMySQL), 1)
			names := cloudNames(fPGMySQL, 3, "database server", "database servers")
			steps = append(steps, fmt.Sprintf("Backup retention is shorter than 14 days on %s.", names))
			gaps = append(gaps, cloudGapPhrase(fPGMySQL.Problem))
			actions = append(actions, cloudAction(cloud.Azure, fPGMySQL, "Increase PostgreSQL and MySQL backup retention to at least 14 days", "cloud_config", "CIS-AZURE-9 / ISO 27001 A.8.13"))
		}
		if hasGeo {
			active = append(active, fGeo)
			blast += maxInt(cloudCount(fGeo), 1)
			names := cloudNames(fGeo, 3, "database server", "database servers")
			steps = append(steps, fmt.Sprintf("Geo-redundant backups are turned off on %s.", names))
			gaps = append(gaps, cloudGapPhrase(fGeo.Problem))
			actions = append(actions, cloudAction(cloud.Azure, fGeo, "Enable geo-redundant backups on PostgreSQL and MySQL servers", "cloud_config", "CIS-AZURE-9 / ISO 27001 A.8.13"))
		}
		score := 74
		sev := cloudRiskSeverity(score)
		entryID := "entry:cloud:azure-ossdb-backup"
		vulnID := "vuln:cloud:az-ossdb-backup"
		crownID := "crown:cloud:azure-ossdb-backup"
		steps = append(steps,
			"Short retention or single-region backups leave PostgreSQL and MySQL databases exposed to destructive attacks and regional outages.",
			"After ransomware, tampering or deletion, clean recovery points may no longer exist.",
		)
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-OSSDB-BACKUP",
			Title:           "PostgreSQL or MySQL servers lack resilient backup protection",
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "PostgreSQL and MySQL database recovery points",
			Likelihood:      cloudLikelihood(fmt.Sprintf("In Azure, %s.", andList(gaps)), svc),
			BusinessRisk:    "Insufficient retention or missing geo-redundancy reduces the chance of restoring databases cleanly after ransomware, accidental deletion or a regional outage.",
			BlastRadius:     blast,
			MITRETactics:    []string{"Impact", "Defense Evasion"},
			MITRETechniques: []string{"T1486", "T1070"},
			AffectedHosts:   cloudAffectedHosts(svc, active, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "Database destruction or outage", Sublabel: "Ransomware or deletion", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Weak database backup policy", Sublabel: countOf(len(active), "gap", "gaps"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Database recovery points", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1486", Label: "Encrypt or corrupt live database records", Evidence: andList(gaps), Exploitability: 0.74},
				{From: vulnID, To: crownID, TechniqueID: "T1070", Label: "Lose clean backups past short or local retention", Evidence: fmt.Sprintf("Weak backup settings across %s", countOf(len(active), "check", "checks")), Exploitability: 0.72},
			},
			Steps:         steps,
			BreakTheChain: actions,
			DefenderKQL:   "AzureActivity\n| where TimeGenerated > ago(14d)\n| where OperationNameValue has_any (\"Microsoft.DBforPostgreSQL/flexibleServers/write\", \"Microsoft.DBforMySQL/flexibleServers/write\", \"Microsoft.DBforPostgreSQL/flexibleServers/delete\", \"Microsoft.DBforMySQL/flexibleServers/delete\")\n| project TimeGenerated, OperationNameValue, ActivityStatusValue, Caller, CallerIpAddress, ResourceGroup, SubscriptionId\n| order by TimeGenerated desc",
		})
	}

	if f, ok := failed["AZ-WEB-BASIC-AUTH"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "publishing policy", "publishing policies")
		score := 78
		sev := cloudRiskSeverity(score)
		title := agree(n, "An Azure web app allows FTP or SCM basic publishing credentials", "Azure web apps allow FTP or SCM basic publishing credentials")
		entryID := "entry:cloud:azure-web-basic-auth"
		vulnID := "vuln:cloud:az-web-basic-auth"
		crownID := "crown:cloud:azure-web-basic-auth"
		step := "One or more Azure web apps allow FTP or SCM basic publishing credentials."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			step = fmt.Sprintf("Basic publishing credentials are allowed on %s.", names)
		case f.WrongTotal > 0:
			step = fmt.Sprintf("Basic publishing credentials are allowed on %s in Azure.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-WEB-BASIC-AUTH",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "internet",
			CrownJewel:      "Azure web app code, deployment slots and app settings",
			Likelihood:      cloudLikelihood(fmt.Sprintf("Static FTP or SCM publishing credentials remain enabled on %s.", names), svc),
			BusinessRisk:    "A guessed or leaked publishing password bypasses Microsoft Entra ID MFA and lets an attacker alter live application code or read secrets.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Credential Access", "Initial Access"},
			MITRETechniques: []string{"T1110", "T1078.004"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "An external deployment login", Sublabel: "FTP or Kudu SCM", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Basic publishing auth enabled", Sublabel: cloudNames(f, 2, "policy", "policies"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Web app code and secrets", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1110", Label: "Guess or replay static publishing credentials", Evidence: f.Found, Exploitability: 0.80},
				{From: vulnID, To: crownID, TechniqueID: "T1078.004", Label: "Upload code or read application settings", Evidence: fmt.Sprintf("Basic publishing credentials allowed on %s", names), Exploitability: 0.78},
			},
			Steps: []string{
				step,
				"An attacker obtains or brute-forces static FTP or SCM credentials outside Entra ID MFA.",
				"They authenticate to Kudu or FTP to replace live code or extract connection strings and secrets.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Disable FTP and SCM basic publishing credentials on Azure web apps", "cloud_config", "CIS-AZURE-7 / ISM-1508"),
			},
			DefenderKQL: "AzureActivity\n| where TimeGenerated > ago(30d)\n| where OperationNameValue has_any (\"Microsoft.Web/sites/basicPublishingCredentialsPolicies/write\", \"Microsoft.Web/sites/config/publishingcredentials/list\")\n| project TimeGenerated, OperationNameValue, ActivityStatusValue, Caller, CallerIpAddress, ResourceGroup, SubscriptionId\n| order by TimeGenerated desc",
		})
	}

	if f, ok := failed["AZ-VAULT-RETENTION"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "key vault", "key vaults")
		score := 72
		sev := cloudRiskSeverity(score)
		title := agree(n, "An Azure Key Vault keeps soft-deleted items for under 90 days", "Azure Key Vaults keep soft-deleted items for under 90 days")
		entryID := "entry:cloud:azure-vault-retention"
		vulnID := "vuln:cloud:az-vault-retention"
		crownID := "crown:cloud:azure-vault-retention"
		step := "One or more Azure Key Vaults retain soft-deleted items for fewer than 90 days."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			step = fmt.Sprintf("Soft-delete retention is under 90 days on %s.", names)
		case f.WrongTotal > 0:
			step = fmt.Sprintf("Soft-delete retention is under 90 days on %s in Azure.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-VAULT-RETENTION",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "Deleted cryptographic keys, secrets and certificates",
			Likelihood:      cloudLikelihood(fmt.Sprintf("Short soft-delete retention reduces recovery time on %s.", names), svc),
			BusinessRisk:    "If a vault key or secret is deleted silently, short retention increases the risk it purges permanently before incident response notices.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Impact", "Defense Evasion"},
			MITRETechniques: []string{"T1486", "T1070"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "A compromised vault operator", Sublabel: target, Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Short soft-delete retention", Sublabel: cloudNames(f, 2, "vault", "vaults"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Recoverable keys and secrets", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1486", Label: "Delete keys, secrets or certificates", Evidence: f.Found, Exploitability: 0.74},
				{From: vulnID, To: crownID, TechniqueID: "T1070", Label: "Let deleted items expire past short retention", Evidence: fmt.Sprintf("Retention under 90 days on %s", names), Exploitability: 0.72},
			},
			Steps: []string{
				step,
				"An attacker or mistaken change deletes critical keys, secrets or certificates.",
				"Because retention is under 90 days, the items purge before recovery or forensic triage completes.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Set Azure Key Vault soft-delete retention to at least 90 days", "cloud_config", "CIS-AZURE-2 / ISM-1511"),
			},
			DefenderKQL: "AzureActivity\n| where TimeGenerated > ago(14d)\n| where OperationNameValue has \"Microsoft.KeyVault/vaults/write\"\n| project TimeGenerated, OperationNameValue, ActivityStatusValue, Caller, CallerIpAddress, ResourceGroup, SubscriptionId\n| order by TimeGenerated desc",
		})
	}

	if f, ok := failed["AZ-REGISTRY-SOFTDELETE"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "container registry", "container registries")
		score := 72
		sev := cloudRiskSeverity(score)
		title := agree(n, "An Azure container registry disables soft delete protection", "Azure container registries disable soft delete protection")
		entryID := "entry:cloud:azure-registry-softdelete"
		vulnID := "vuln:cloud:az-registry-softdelete"
		crownID := "crown:cloud:azure-registry-softdelete"
		step := "One or more Azure container registries have soft delete protection disabled."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			step = fmt.Sprintf("Soft delete protection is disabled on %s.", names)
		case f.WrongTotal > 0:
			step = fmt.Sprintf("Soft delete protection is disabled on %s in Azure.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-REGISTRY-SOFTDELETE",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "Container images and deployment artefacts",
			Likelihood:      cloudLikelihood(fmt.Sprintf("Soft delete is disabled on %s.", names), svc),
			BusinessRisk:    "Deleted images, manifests or signed tags disappear immediately, delaying rollback or recovery after tampering or ransomware.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Impact", "Defense Evasion"},
			MITRETechniques: []string{"T1486", "T1070"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "A compromised registry identity", Sublabel: target, Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Registry soft delete disabled", Sublabel: cloudNames(f, 2, "registry", "registries"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Production container images", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1486", Label: "Delete production images and manifests", Evidence: f.Found, Exploitability: 0.74},
				{From: vulnID, To: crownID, TechniqueID: "T1070", Label: "Remove known-good rollback artefacts permanently", Evidence: fmt.Sprintf("Soft delete disabled on %s", names), Exploitability: 0.72},
			},
			Steps: []string{
				step,
				"An attacker with registry delete permissions removes production tags or signed container manifests.",
				"Without soft delete enabled, known-good images cannot be restored from the registry.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Enable soft delete policy on Azure container registries", "cloud_config", "CIS-AZURE-9 / ISO 27001 A.8.13"),
			},
			DefenderKQL: "AzureActivity\n| where TimeGenerated > ago(14d)\n| where OperationNameValue has \"Microsoft.ContainerRegistry/registries/write\"\n| project TimeGenerated, OperationNameValue, ActivityStatusValue, Caller, CallerIpAddress, ResourceGroup, SubscriptionId\n| order by TimeGenerated desc",
		})
	}

	if f, ok := failed["AZ-STORAGE-COPY-SCOPE"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "storage account", "storage accounts")
		score := 74
		sev := cloudRiskSeverity(score)
		title := agree(n, "An Azure storage account allows copies from any tenant", "Azure storage accounts allow copies from any tenant")
		entryID := "entry:cloud:azure-storage-copy-scope"
		vulnID := "vuln:cloud:az-storage-copy-scope"
		crownID := "crown:cloud:azure-storage-copy-scope"
		step := "One or more Azure storage accounts leave allowedCopyScope unset."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			step = fmt.Sprintf("Copy operations are unrestricted on %s.", names)
		case f.WrongTotal > 0:
			step = fmt.Sprintf("Copy operations are unrestricted on %s in Azure.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-STORAGE-COPY-SCOPE",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "Blobs and files in Azure Storage",
			Likelihood:      cloudLikelihood(fmt.Sprintf("Unrestricted copy scope on %s allows cross-tenant copy operations.", names), svc),
			BusinessRisk:    "An attacker with data-plane rights can stage or copy blobs across external tenants without hitting tenant boundary restrictions.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Initial Access", "Collection"},
			MITRETechniques: []string{"T1078.004", "T1530"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "A compromised storage caller", Sublabel: target, Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Unrestricted allowedCopyScope", Sublabel: cloudNames(f, 2, "account", "accounts"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Azure Storage blobs and files", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1078.004", Label: "Invoke copy operations across storage accounts", Evidence: f.Found, Exploitability: 0.76},
				{From: vulnID, To: crownID, TechniqueID: "T1530", Label: "Transfer data across tenant boundaries", Evidence: fmt.Sprintf("Unrestricted copy scope on %s", names), Exploitability: 0.74},
			},
			Steps: []string{
				step,
				"An attacker uses valid credentials or SAS links to initiate server-side copy operations from an external tenant.",
				"Data moves across tenant boundaries without failing the storage copy-scope policy.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Set allowedCopyScope to AAD or PrivateLink on Azure storage accounts", "cloud_config", "CIS-AZURE-7 / ISM-1508"),
			},
			DefenderKQL: "AzureActivity\n| where TimeGenerated > ago(30d)\n| where OperationNameValue has \"Microsoft.Storage/storageAccounts/write\"\n| project TimeGenerated, OperationNameValue, ActivityStatusValue, Caller, CallerIpAddress, ResourceGroup, SubscriptionId\n| order by TimeGenerated desc",
		})
	}

	if f, ok := failed["AZ-SQL-DB-GEO-BACKUP"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "SQL database", "SQL databases")
		score := 72
		sev := cloudRiskSeverity(score)
		title := agree(n, "An Azure SQL database lacks geo-redundant backups", "Azure SQL databases lack geo-redundant backups")
		entryID := "entry:cloud:azure-sql-db-geo-backup"
		vulnID := "vuln:cloud:az-sql-db-geo-backup"
		crownID := "crown:cloud:azure-sql-db-geo-backup"
		step := "One or more Azure SQL databases use Local or Zone backup storage redundancy."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			step = fmt.Sprintf("Geo-redundant backup storage is not configured on %s.", names)
		case f.WrongTotal > 0:
			step = fmt.Sprintf("Geo-redundant backup storage is not configured on %s in Azure.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-SQL-DB-GEO-BACKUP",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "Azure SQL database recovery points",
			Likelihood:      cloudLikelihood(fmt.Sprintf("Backups for %s stay within a single Azure region.", names), svc),
			BusinessRisk:    "A regional outage or destructive incident can leave SQL databases with no recoverable off-region backup.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Impact", "Defense Evasion"},
			MITRETechniques: []string{"T1486", "T1070"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "Regional outage or database wipe", Sublabel: target, Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Single-region backup storage", Sublabel: cloudNames(f, 2, "database", "databases"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "SQL database backups", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1486", Label: "Disrupt primary database availability", Evidence: f.Found, Exploitability: 0.74},
				{From: vulnID, To: crownID, TechniqueID: "T1070", Label: "Lose recovery options without geo-redundant copies", Evidence: fmt.Sprintf("Local or zone-only backups on %s", names), Exploitability: 0.72},
			},
			Steps: []string{
				step,
				"A destructive attack or regional outage impacts the primary SQL server region.",
				"Because backups are not replicated to a paired region, clean restoration is delayed or impossible.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Set Azure SQL database backup storage redundancy to Geo or GeoZone", "cloud_config", "CIS-AZURE-9 / ISO 27001 A.8.13"),
			},
			DefenderKQL: "AzureActivity\n| where TimeGenerated > ago(14d)\n| where OperationNameValue has_any (\"Microsoft.Sql/servers/databases/write\", \"Microsoft.Sql/servers/databases/delete\")\n| project TimeGenerated, OperationNameValue, ActivityStatusValue, Caller, CallerIpAddress, ResourceGroup, SubscriptionId\n| order by TimeGenerated desc",
		})
	}

	if f, ok := failed["AZ-APIM-CIPHERS"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "API Management service", "API Management services")
		score := 72
		sev := cloudRiskSeverity(score)
		title := agree(n, "An API Management service allows 3DES or backend SSL 3.0", "API Management services allow 3DES or backend SSL 3.0")
		entryID := "entry:cloud:azure-apim-ciphers"
		vulnID := "vuln:cloud:az-apim-ciphers"
		crownID := "crown:cloud:azure-apim-ciphers"
		step := "One or more Azure API Management services keep 3DES cipher suites or backend SSL 3.0 enabled."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			step = fmt.Sprintf("Weak 3DES cipher or backend SSL 3.0 settings are enabled on %s.", names)
		case f.WrongTotal > 0:
			step = fmt.Sprintf("Weak 3DES cipher or backend SSL 3.0 settings are enabled on %s in Azure.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-AZURE-APIM-CIPHERS",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "network",
			CrownJewel:      "API traffic, tokens and backend payloads",
			Likelihood:      cloudLikelihood(fmt.Sprintf("Weak cipher or protocol settings remain enabled on %s.", names), svc),
			BusinessRisk:    "An on-path attacker can downgrade connections or exploit deprecated 3DES and SSL 3.0 ciphers to expose API credentials or data.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Credential Access", "Collection"},
			MITRETechniques: []string{"T1557", "T1530"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "An on-path network attacker", Sublabel: "Weak TLS negotiation", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "3DES or backend SSL 3.0 enabled", Sublabel: cloudNames(f, 2, "gateway", "gateways"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "API credentials and payloads", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1557", Label: "Downgrade API TLS negotiation to 3DES or SSL 3.0", Evidence: f.Found, Exploitability: 0.74},
				{From: vulnID, To: crownID, TechniqueID: "T1530", Label: "Intercept tokens or sensitive API responses", Evidence: fmt.Sprintf("Weak ciphers or SSL 3.0 enabled on %s", names), Exploitability: 0.72},
			},
			Steps: []string{
				step,
				"An attacker on a network path triggers or intercepts connections using deprecated 3DES or SSL 3.0.",
				"Weak transport encryption raises the risk of exposing API tokens and backend data.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.Azure, f, "Disable 3DES cipher and backend SSL 3.0 on Azure API Management services", "cloud_config", "CIS-AZURE-8 / NIST PR.DS-02"),
			},
			DefenderKQL: "AzureActivity\n| where TimeGenerated > ago(14d)\n| where OperationNameValue has \"Microsoft.ApiManagement/service/write\"\n| project TimeGenerated, OperationNameValue, ActivityStatusValue, Caller, CallerIpAddress, ResourceGroup, SubscriptionId\n| order by TimeGenerated desc",
		})
	}

	return paths
}

func discoverDevOpsPaths(svc cloud.Service, failed map[string]cloud.Finding) []DiscoveredPath {
	var paths []DiscoveredPath
	target := cloudTarget(svc, "Azure DevOps")

	if f, ok := failed["DO-PROJECT-PUBLIC"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "project", "projects")
		score := 86
		sev := cloudRiskSeverity(score)
		title := agree(n, "Anyone can read an Azure DevOps project", "Anyone can read Azure DevOps projects")
		entryID := "entry:cloud:devops-public"
		vulnID := "vuln:cloud:do-project-public"
		crownID := "crown:cloud:devops-source"
		publicStep := "One or more Azure DevOps projects can be opened without signing in."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			publicStep = fmt.Sprintf("The Azure DevOps %s %s can be opened without signing in.", agree(n, "project", "projects"), names)
		case f.WrongTotal > 0:
			publicStep = fmt.Sprintf("%s in Azure DevOps can be opened without signing in.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-DEVOPS-PUBLIC",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "internet",
			CrownJewel:      "Source code, work items and build artefacts",
			Likelihood:      cloudLikelihood(fmt.Sprintf("Public visibility is turned on for %s in Azure DevOps.", names), svc),
			BusinessRisk:    "Strangers can read code, plans and build artefacts for leaked secrets.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Reconnaissance", "Collection", "Credential Access"},
			MITRETechniques: []string{"T1595", "T1530", "T1552"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure DevOps"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "The internet", Sublabel: "No sign-in required", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Public Azure DevOps project", Sublabel: cloudNames(f, 2, "project", "projects"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Source code, work items and build artefacts", Sublabel: target, Severity: "critical"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1595", Label: "Browse public project", Evidence: f.Found, Exploitability: 0.96},
				{From: vulnID, To: crownID, TechniqueID: "T1530", Label: "Read repositories, work items and builds", Evidence: fmt.Sprintf("Public projects: %s", names), Exploitability: 0.94},
			},
			Steps: []string{
				publicStep,
				"An outsider downloads repositories, work items and build artefacts directly.",
				"They search the code and logs for passwords, keys and ways into internal systems.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.DevOps, f, "Change public Azure DevOps projects to private", "cloud_config", "ISM-1420"),
			},
			DefenderKQL: "// Check Entra ID audit records for Azure DevOps configuration and permission changes.\nAuditLogs\n| where TimeGenerated > ago(14d)\n| where tostring(TargetResources) has_any (\"Azure DevOps\", \"Visual Studio\") or OperationName has_any (\"Update policy\", \"Update application\")\n| project TimeGenerated, OperationName, InitiatedBy, TargetResources, Result",
		})
	}

	pipelineDefs := []struct {
		id    string
		title string
		e8    string
		step  string
	}{
		{"DO-REPO-REVIEW", "Require pull request reviews on default branches in Azure DevOps", "ISM-1508", "Changes to the default branch do not require another reviewer."},
		{"DO-REPO-RESET-VOTES", "Reset Azure DevOps pull request votes on new commits", "ISM-1546", "A developer pushes unreviewed changes after an approval because pull request votes do not reset."},
		{"DO-CONNECTION-OPEN", "Restrict Azure DevOps service connections to approved pipelines", "E8-P5 / ISM-1508", "Any pipeline can use a shared service connection to cloud environments."},
		{"DO-PIPELINE-FORKS", "Stop Azure DevOps builds of forks from receiving secrets", "ISM-1508", "Pull requests from forked repositories can access pipeline secrets."},
		{"DO-PIPELINE-FORK-APPROVAL", "Require a team member comment before Azure DevOps builds fork pull requests", "ISM-1508", "Pull requests from forked repositories can run builds automatically without a team member comment."},
		{"DO-VARIABLES-SECRET", "Rotate exposed passwords and lock them in Azure DevOps variable groups", "ISM-1508", "Variable groups store values that look like passwords in plain text."},
		{"DO-VARIABLES-OPEN", "Restrict Azure DevOps variable groups to approved pipelines", "E8-P5 / ISM-1508", "Any pipeline in the project can read secrets and variables from an unrestricted variable group."},
		{"DO-VARIABLES-CHECKS", "Add an approval, branch control or required template check to Azure DevOps variable groups", "ISM-1546", "Variable groups expose secrets to pipeline runs with no approval, branch control or required template check."},
		{"DO-ENV-OPEN", "Restrict Azure DevOps deployment environments to approved pipelines", "E8-P5 / ISM-1508", "Any pipeline in the project can deploy directly to an unrestricted environment."},
		{"DO-ENV-CHECKS", "Add an approval, branch control or required template check to Azure DevOps environments", "ISM-1546", "Deployment environments accept releases with no approval, branch control or required template check."},
		{"DO-CONNECTION-CHECKS", "Add an approval, branch control or required template check to Azure DevOps service connections", "ISM-1546", "Service connections to cloud environments accept pipeline runs with no approval, branch control or required template check."},
		{"DO-QUEUE-OPEN", "Restrict self-hosted Azure DevOps agent pools to approved pipelines", "E8-P5 / ISM-1508", "Any pipeline in the project can execute code on a self-hosted agent pool inside your network."},
		{"DO-QUEUE-CHECKS", "Add an approval, branch control or required template check to self-hosted Azure DevOps agent pools", "ISM-1546", "Self-hosted agent pools run pipeline jobs inside your network with no approval, branch control or required template check."},
		{"DO-SECUREFILE-OPEN", "Restrict Azure DevOps secure files to approved pipelines", "E8-P5 / ISM-1508", "Any pipeline in the project can download signing certificates or credential files from Library."},
		{"DO-SECUREFILE-CHECKS", "Add an approval, branch control or required template check to Azure DevOps secure files", "ISM-1546", "Secure files in Library accept pipeline downloads with no approval, branch control or required template check."},
	}
	var actions []RemediationAction
	var activeFindings []cloud.Finding
	var steps []string
	var gaps []string
	forksOpen := false
	for _, def := range pipelineDefs {
		f, ok := failed[def.id]
		if !ok {
			continue
		}
		if def.id == "DO-PIPELINE-FORKS" || def.id == "DO-PIPELINE-FORK-APPROVAL" {
			forksOpen = true
		}
		activeFindings = append(activeFindings, f)
		actions = append(actions, cloudAction(cloud.DevOps, f, def.title, "cloud_config", def.e8))
		steps = append(steps, def.step)
		gaps = append(gaps, cloudGapPhrase(f.Problem))
	}
	if len(actions) > 0 {
		entryVector := "cloud_identity"
		entryLabel := "A compromised developer account"
		title := "Weak Azure DevOps controls let code or secret theft reach production"
		score := 74
		if len(actions) > 1 {
			score = 78
		}
		if forksOpen {
			entryVector = "internet"
			entryLabel = "An external fork pull request"
			score = 86
			if len(actions) == 1 {
				title = "Builds of forks in Azure DevOps can expose pipeline secrets"
			} else {
				title = "Weak Azure DevOps controls expose secrets and production pipelines"
			}
		}
		sev := cloudRiskSeverity(score)
		steps = append(steps, "An attacker uses those weaknesses to read secrets or run their own code against production Azure subscriptions.")
		entryID := "entry:cloud:devops-pipeline"
		vulnID := "vuln:cloud:do-pipeline"
		crownID := "crown:cloud:devops-prod"
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-DEVOPS-PIPELINE",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     entryVector,
			CrownJewel:      "Production Azure subscriptions and build secrets",
			Likelihood:      cloudLikelihood(fmt.Sprintf("In %s, %s.", target, andList(gaps)), svc),
			BusinessRisk:    "Unreviewed code, open service connections or leaked pipeline variables can give an attacker access to production Azure subscriptions.",
			BlastRadius:     len(actions),
			MITRETactics:    []string{"Initial Access", "Credential Access", "Collection"},
			MITRETechniques: []string{"T1078.004", "T1552", "T1530"},
			AffectedHosts:   cloudAffectedHosts(svc, activeFindings, "Azure DevOps"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: entryLabel, Sublabel: target, Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Unprotected code and pipelines", Sublabel: countOf(len(actions), "weakness", "weaknesses"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Production Azure subscriptions and build secrets", Sublabel: target, Severity: "critical"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1078.004", Label: "Push code or trigger a pipeline", Evidence: andList(gaps), Exploitability: 0.87},
				{From: vulnID, To: crownID, TechniqueID: "T1552", Label: "Harvest secrets or deploy to production", Evidence: fmt.Sprintf("%s found in %s", countOf(len(actions), "pipeline weakness", "pipeline weaknesses"), target), Exploitability: 0.88},
			},
			Steps:         steps,
			BreakTheChain: actions,
			DefenderKQL:   "// Check Entra ID sign-ins from service principals tied to Azure DevOps pipelines.\nAADServicePrincipalSignInLogs\n| where TimeGenerated > ago(14d)\n| project TimeGenerated, ServicePrincipalName, AppId, IPAddress, ResourceDisplayName, ResultType",
		})
	}

	if f, ok := failed["DO-PIPELINE-CLASSIC"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "project", "projects")
		score := 74
		sev := cloudRiskSeverity(score)
		title := agree(n, "An Azure DevOps project still allows classic pipelines", "Azure DevOps projects still allow classic pipelines")
		entryID := "entry:cloud:devops-classic"
		vulnID := "vuln:cloud:do-pipeline-classic"
		crownID := "crown:cloud:devops-classic"
		step := "One or more Azure DevOps projects still allow creation of classic build or release pipelines."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			step = fmt.Sprintf("Classic build or release pipelines can still be created in %s.", names)
		case f.WrongTotal > 0:
			step = fmt.Sprintf("Classic build or release pipelines can still be created in %s in Azure DevOps.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-DEVOPS-CLASSIC-PIPELINES",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "Deployment pipelines and production environments",
			Likelihood:      cloudLikelihood(fmt.Sprintf("Classic build or release pipelines remain enabled in %s.", names), svc),
			BusinessRisk:    "Classic pipelines bypass Git-based YAML code review and branch protection, making unauthorised pipeline edits harder to spot.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Initial Access", "Persistence"},
			MITRETechniques: []string{"T1078.004", "T1098"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure DevOps"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "A compromised DevOps account", Sublabel: target, Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Classic pipelines enabled", Sublabel: cloudNames(f, 2, "project", "projects"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Build and release pipelines", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1078.004", Label: "Edit or create a classic pipeline outside Git review", Evidence: f.Found, Exploitability: 0.76},
				{From: vulnID, To: crownID, TechniqueID: "T1098", Label: "Run unreviewed deployment steps in release jobs", Evidence: fmt.Sprintf("Classic pipelines allowed in %s", names), Exploitability: 0.74},
			},
			Steps: []string{
				step,
				"An attacker with edit rights creates or modifies a classic pipeline without opening a pull request.",
				"Unreviewed build or release steps execute with project service connections.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.DevOps, f, "Disable creation of classic build and release pipelines in Azure DevOps", "cloud_config", "ISO 27001 A.8.25 / ISM-1546"),
			},
			DefenderKQL: "AuditLogs\n| where TimeGenerated > ago(14d)\n| where tostring(TargetResources) has_any (\"Azure DevOps\", \"Visual Studio\") or OperationName has_any (\"Update policy\", \"Update application\")\n| project TimeGenerated, OperationName, InitiatedBy, TargetResources, Result\n| order by TimeGenerated desc",
		})
	}

	if f, ok := failed["DO-PIPELINE-SCOPE"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "project", "projects")
		score := 76
		sev := cloudRiskSeverity(score)
		title := agree(n, "An Azure DevOps project gives pipelines cross-project token access", "Azure DevOps projects give pipelines cross-project token access")
		entryID := "entry:cloud:devops-scope"
		vulnID := "vuln:cloud:do-pipeline-scope"
		crownID := "crown:cloud:devops-scope"
		step := "One or more Azure DevOps projects allow pipeline job tokens to reach beyond their own project and repositories."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			step = fmt.Sprintf("Pipeline job authorisation scope reaches outside the current project in %s.", names)
		case f.WrongTotal > 0:
			step = fmt.Sprintf("Pipeline job authorisation scope reaches outside the current project in %s in Azure DevOps.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-DEVOPS-JOB-SCOPE",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "Repositories and secrets in sibling Azure DevOps projects",
			Likelihood:      cloudLikelihood(fmt.Sprintf("Pipelines reach beyond their own project in %s.", names), svc),
			BusinessRisk:    "A compromised pipeline in a lower-trust project can reuse its job token to read repositories or resources in sensitive sibling projects.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Credential Access", "Collection"},
			MITRETechniques: []string{"T1528", "T1530"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure DevOps"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "A compromised build job", Sublabel: "Wide job token scope", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Cross-project job scope", Sublabel: cloudNames(f, 2, "project", "projects"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Sibling project repositories", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1528", Label: "Use an over-scoped pipeline job access token", Evidence: f.Found, Exploitability: 0.78},
				{From: vulnID, To: crownID, TechniqueID: "T1530", Label: "Clone or read assets from other projects", Evidence: fmt.Sprintf("Unscoped job tokens in %s", names), Exploitability: 0.76},
			},
			Steps: []string{
				step,
				"An attacker alters a build script inside a lower-trust project.",
				"The pipeline job token crosses project boundaries to read code or artefacts from sibling projects.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.DevOps, f, "Limit Azure DevOps pipeline job authorisation scope to the current project and explicit repositories", "cloud_config", "E8-P5 / ISO 27001 A.8.25"),
			},
			DefenderKQL: "AADServicePrincipalSignInLogs\n| where TimeGenerated > ago(14d)\n| project TimeGenerated, ServicePrincipalName, AppId, IPAddress, ResourceDisplayName, ResultType\n| order by TimeGenerated desc",
		})
	}

	if f, ok := failed["DO-REPO-BUILD"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "repository", "repositories")
		score := 74
		sev := cloudRiskSeverity(score)
		title := agree(n, "An Azure DevOps repository skips build validation on merges", "Azure DevOps repositories skip build validation on merges")
		entryID := "entry:cloud:devops-build-validation"
		vulnID := "vuln:cloud:do-repo-build"
		crownID := "crown:cloud:devops-build-validation"
		step := "One or more Azure DevOps repositories allow pull requests to merge without a required build validation policy."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			step = fmt.Sprintf("Pull requests can merge without required build validation in %s.", names)
		case f.WrongTotal > 0:
			step = fmt.Sprintf("Pull requests can merge without required build validation in %s in Azure DevOps.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-DEVOPS-BUILD-VALIDATION",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "Protected default branches and release builds",
			Likelihood:      cloudLikelihood(fmt.Sprintf("Required build validation checks are missing on %s.", names), svc),
			BusinessRisk:    "Unchecked code changes or broken security tests can merge straight to default branches and flow into production builds.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Initial Access", "Persistence"},
			MITRETechniques: []string{"T1078.004", "T1098"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure DevOps"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "A compromised developer account", Sublabel: target, Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "No required build validation", Sublabel: cloudNames(f, 2, "repo", "repos"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Default branch and releases", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1078.004", Label: "Open a pull request skipping automated build checks", Evidence: f.Found, Exploitability: 0.76},
				{From: vulnID, To: crownID, TechniqueID: "T1098", Label: "Merge unverified changes to the default branch", Evidence: fmt.Sprintf("Build validation missing on %s", names), Exploitability: 0.74},
			},
			Steps: []string{
				step,
				"A developer or hijacked account merges a pull request without automated build or security checks running.",
				"Malicious or untested code reaches the default branch and subsequent deployment pipelines.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.DevOps, f, "Require a blocking build validation policy on Azure DevOps default branches", "cloud_config", "ISO 27001 A.8.25 / ISM-1546"),
			},
			DefenderKQL: "AuditLogs\n| where TimeGenerated > ago(14d)\n| where tostring(TargetResources) has_any (\"Azure DevOps\", \"Visual Studio\") or OperationName has_any (\"Update policy\", \"Update application\")\n| project TimeGenerated, OperationName, InitiatedBy, TargetResources, Result\n| order by TimeGenerated desc",
		})
	}

	if f, ok := failed["DO-PIPELINE-BADGES"]; ok {
		n := cloudCount(f)
		names := cloudNames(f, 3, "project", "projects")
		score := 64
		sev := cloudRiskSeverity(score)
		title := agree(n, "An Azure DevOps project exposes pipeline status badges publicly", "Azure DevOps projects expose pipeline status badges publicly")
		entryID := "entry:cloud:devops-public-badges"
		vulnID := "vuln:cloud:do-pipeline-badges"
		crownID := "crown:cloud:devops-public-badges"
		step := "One or more Azure DevOps projects allow anonymous access to pipeline status badges."
		switch {
		case strings.TrimSpace(f.Names(3)) != "":
			step = fmt.Sprintf("Pipeline status badges are visible without signing in for %s.", names)
		case f.WrongTotal > 0:
			step = fmt.Sprintf("Pipeline status badges are visible without signing in for %s in Azure DevOps.", names)
		}
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-DEVOPS-PUBLIC-BADGES",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "internet",
			CrownJewel:      "Internal build status and release timing metadata",
			Likelihood:      cloudLikelihood(fmt.Sprintf("Anonymous status badge access is enabled on %s.", names), svc),
			BusinessRisk:    "Outsiders can monitor build health, release cadence and pipeline identifiers without signing in.",
			BlastRadius:     maxInt(n, 1),
			MITRETactics:    []string{"Reconnaissance", "Collection"},
			MITRETechniques: []string{"T1595", "T1530"},
			AffectedHosts:   cloudAffectedHosts(svc, []cloud.Finding{f}, "Azure DevOps"),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "The internet", Sublabel: "Anonymous badge URL", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Public pipeline status badges", Sublabel: cloudNames(f, 2, "project", "projects"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Build status and identifiers", Sublabel: target, Severity: "medium"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1595", Label: "Request unauthenticated pipeline badge endpoints", Evidence: f.Found, Exploitability: 0.66},
				{From: vulnID, To: crownID, TechniqueID: "T1530", Label: "Collect build health and release timing metadata", Evidence: fmt.Sprintf("Public badges enabled on %s", names), Exploitability: 0.64},
			},
			Steps: []string{
				step,
				"An outsider queries the badge URL without authenticating.",
				"They track deployment timing, failing builds and pipeline names for targeted attacks.",
			},
			BreakTheChain: []RemediationAction{
				cloudAction(cloud.DevOps, f, "Require sign-in for Azure DevOps pipeline status badges", "cloud_config", "ISO 27001 A.8.25"),
			},
			DefenderKQL: "AuditLogs\n| where TimeGenerated > ago(14d)\n| where tostring(TargetResources) has_any (\"Azure DevOps\", \"Visual Studio\") or OperationName has_any (\"Update policy\", \"Update application\")\n| project TimeGenerated, OperationName, InitiatedBy, TargetResources, Result\n| order by TimeGenerated desc",
		})
	}

	return paths
}

func discoverAtlassianPath(svc cloud.Service, failed map[string]cloud.Finding) (DiscoveredPath, bool) {
	target := cloudTarget(svc, "Atlassian")
	defs := []struct {
		id     string
		title  string
		severe bool
		step   string
	}{
		{"AT-JIRA-PROJECTS", "Turn off anonymous access to Jira projects", true, "Anyone on the internet can read public Jira projects and their work items."},
		{"AT-CONFLUENCE-SPACES", "Turn off anonymous access to Confluence spaces", true, "Anyone on the internet can read public Confluence spaces and internal runbooks."},
		{"AT-JIRA-PEOPLE", "Remove public access to browse Jira staff accounts", false, "Anyone on the internet can look up staff names and email addresses in Jira."},
		{"AT-JIRA-FILTERS", "Restrict public Jira saved searches", false, "Anyone on the internet can view saved Jira searches and who owns them."},
		{"AT-JIRA-DASHBOARDS", "Restrict public Jira dashboards", false, "Anyone on the internet can open shared Jira dashboards and see their owners."},
		{"AT-JIRA-WRITE", "Stop strangers from creating Jira work items", false, "Anyone on the internet can create work items in Jira without signing in."},
	}
	var actions []RemediationAction
	var activeFindings []cloud.Finding
	var steps []string
	var gaps []string
	hasSevere := false
	hasContent := false
	hasPeople := false
	hasWrite := false
	for _, def := range defs {
		f, ok := failed[def.id]
		if !ok {
			continue
		}
		if def.severe {
			hasSevere = true
		}
		switch def.id {
		case "AT-JIRA-PROJECTS", "AT-CONFLUENCE-SPACES", "AT-JIRA-FILTERS", "AT-JIRA-DASHBOARDS":
			hasContent = true
		case "AT-JIRA-PEOPLE":
			hasPeople = true
		case "AT-JIRA-WRITE":
			hasWrite = true
		}
		activeFindings = append(activeFindings, f)
		actions = append(actions, cloudAction(cloud.Atlassian, f, def.title, "cloud_config", "ISM-1420"))
		steps = append(steps, def.step)
		gaps = append(gaps, cloudGapPhrase(f.Problem))
	}
	if len(actions) == 0 {
		return DiscoveredPath{}, false
	}

	var impacts []string
	if hasContent {
		if hasSevere {
			impacts = append(impacts, "read internal runbooks and exposed passwords")
		} else {
			impacts = append(impacts, "see internal data in shared Jira searches or dashboards")
		}
	}
	if hasPeople {
		impacts = append(impacts, "collect staff lists for targeted phishing")
	}
	if hasWrite {
		impacts = append(impacts, "create spam or untrusted work items")
	}
	businessRisk := "Outsiders can " + andList(impacts) + "."

	score := 74
	title := "Anyone can see or add to Jira without signing in"
	crown := "Jira details and staff directory"
	if hasSevere {
		score = 86
		title = "Anyone can read public Jira or Confluence content"
		crown = "Internal runbooks, credentials and staff details"
	}
	sev := cloudRiskSeverity(score)
	steps = append(steps, "Search engines and outsiders can collect those details for targeted phishing or reuse any exposed credentials.")
	entryID := "entry:cloud:atlassian-public"
	vulnID := "vuln:cloud:atlassian-public"
	crownID := "crown:cloud:atlassian-data"
	return DiscoveredPath{
		ID:              "AP-CLOUD-ATLASSIAN-PUBLIC",
		Title:           title,
		Severity:        sev,
		RiskScore:       score,
		EntryVector:     "internet",
		CrownJewel:      crown,
		Likelihood:      cloudLikelihood(fmt.Sprintf("Without signing in to %s, %s.", target, andList(gaps)), svc),
		BusinessRisk:    businessRisk,
		BlastRadius:     len(actions),
		MITRETactics:    []string{"Reconnaissance", "Collection", "Credential Access"},
		MITRETechniques: []string{"T1595", "T1530", "T1552"},
		AffectedHosts:   cloudAffectedHosts(svc, activeFindings, "Atlassian"),
		Nodes: []GraphNode{
			{ID: entryID, Type: NodeEntryPoint, Label: "The internet", Sublabel: target, Severity: sev},
			{ID: vulnID, Type: NodeVulnerability, Label: "Public Jira or Confluence access", Sublabel: countOf(len(actions), "exposed setting", "exposed settings"), Severity: sev},
			{ID: crownID, Type: NodeCrownJewel, Label: crown, Sublabel: target, Severity: sev},
		},
		Edges: []GraphEdge{
			{From: entryID, To: vulnID, TechniqueID: "T1595", Label: "Find public Jira and Confluence pages", Evidence: andList(gaps), Exploitability: 0.95},
			{From: vulnID, To: crownID, TechniqueID: "T1530", Label: "Collect runbooks, credentials or staff lists", Evidence: fmt.Sprintf("%s exposed on %s", countOf(len(actions), "setting", "settings"), target), Exploitability: 0.91},
		},
		Steps:         steps,
		BreakTheChain: actions,
		DefenderKQL:   "// Check Entra ID sign-ins to Atlassian from risky or unmanaged sessions.\nSigninLogs\n| where TimeGenerated > ago(14d)\n| where AppDisplayName has_any (\"Atlassian\", \"Jira\", \"Confluence\")\n| where ResultType == \"0\" and (RiskLevelDuringSignIn in (\"high\", \"medium\") or tostring(DeviceDetail.isCompliant) != \"true\")\n| project TimeGenerated, UserPrincipalName, AppDisplayName, IPAddress, Location, RiskLevelDuringSignIn, ResultType",
	}, true
}
