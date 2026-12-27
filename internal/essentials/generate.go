//go:build ignore

// This program makes framework.json from the OSCAL files that ASD publishes at https://www.cyber.gov.au/e4eit/oscal.
//
//	go run generate.go <folder with E4EIT_catalog.json and E4EIT_mapping-collection.json>
package main

import (
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"strings"

	"github.com/jusso-dev/numbat/internal/essentials"
)

type prop struct{ Name, Value string }

type part struct {
	ID, Class, Prose string
	Parts            []part
}

type link struct{ Href, Rel, Text string }

type control struct {
	ID    string
	Props []prop
	Links []link
	Parts []part
}

type group struct {
	ID, Title string
	Parts     []part
	Groups    []group
	Controls  []control
}

type resource struct{ UUID, Title string }

type catalogue struct {
	Catalog struct {
		Metadata struct{ Version, Published string }
		Groups   []group
	}
}

type mappings struct {
	Collection struct {
		Mappings []struct {
			Target struct{ Href string } `json:"target-resource"`
			Maps   []struct {
				Sources, Targets []struct {
					ID string `json:"id-ref"`
				}
			}
		}
		BackMatter struct{ Resources []resource } `json:"back-matter"`
	} `json:"mapping-collection"`
}

// The domains are in Annex A of ASD's assessment evidence guide, and in the order its reports use. OSCAL only has
// their identifiers.
var domains = []essentials.Domain{
	{ID: "governance-and-culture", Name: "Governance and culture", Description: "Policies, risk management processes, roles and security culture that underpin the cyber security program."},
	{ID: "visibility-and-response", Name: "Visibility and response", Description: "Procedures and capabilities for detecting, analysing and responding to cyber security events and incidents."},
	{ID: "boundary-services", Name: "Boundary services", Phase: 1, Description: "Assets at network boundaries that broker connectivity between environments of different trust levels, including internet-facing services and edge devices."},
	{ID: "identity-services", Name: "Identity services", Phase: 1, Description: "Enterprise-wide identity, credential and access management services such as directories, authentication and authorisation services or credential stores."},
	{ID: "critical-processes-and-services", Name: "Critical processes and services", Phase: 2, Description: "Core processes and services that are critical to delivering primary organisational outcomes."},
	{ID: "privileged-environments", Name: "Privileged environments", Phase: 2, Description: "Systems and services that support privileged activities, management services and high-impact administrative functions."},
	{ID: "business-systems", Name: "Business systems", Phase: 3, Description: "Supporting enterprise functions that collectively enable organisational operations."},
	{ID: "user-devices", Name: "User devices", Phase: 3, Description: "Endpoints issued to the workforce, including desktops and laptops."},
}

// What each mapped framework is called in the console. A new one has to be named here.
var frameworks = []struct{ in, name string }{
	{"Information Security Manual", "ISM"},
	{"Essential Eight", "Essential Eight"},
	{"NIST Cybersecurity Framework", "NIST CSF 2.0"},
	{"800-171", "NIST SP 800-171r3"},
	{"Energy Sector", "AESCSF v2"},
}

func main() {
	log.SetFlags(0)
	if len(os.Args) != 2 {
		log.Fatal("say which folder has the OSCAL files")
	}
	var c catalogue
	read(filepath.Join(os.Args[1], "E4EIT_catalog.json"), &c)
	var m mappings
	read(filepath.Join(os.Args[1], "E4EIT_mapping-collection.json"), &m)

	fw := essentials.Framework{
		Name: "ASD Essentials for enterprise IT", Version: c.Catalog.Metadata.Version, Published: c.Catalog.Metadata.Published[:10],
		Source: "https://www.cyber.gov.au/essentials/essentials-for-enterprise-it", Domains: domains,
	}
	refs := references(m)
	for _, function := range c.Catalog.Groups {
		for _, g := range function.Groups {
			p := essentials.Principle{ID: g.ID, Name: strings.TrimPrefix(g.Title, g.ID+" - "), Function: strings.TrimSuffix(function.Title, " principles"), Text: g.Parts[0].Prose}
			for _, ctl := range g.Controls {
				a := essentials.Action{ID: ctl.ID, References: refs[ctl.ID]}
				for _, pr := range ctl.Props {
					if pr.Name == "domain" {
						a.Domains = append(a.Domains, pr.Value)
					}
				}
				for _, l := range ctl.Links {
					if l.Rel == "mitigated-technique" {
						a.Techniques = append(a.Techniques, strings.TrimPrefix(l.Text, "Mitigated technique: "))
					}
				}
				statements(&a, ctl.Parts)
				if a.Text == "" || len(a.Domains) == 0 || len(a.NotEffective)*len(a.PartiallyEffective)*len(a.FullyEffective) == 0 {
					log.Fatalf("%s is incomplete", a.ID)
				}
				p.Actions = append(p.Actions, a)
			}
			fw.Principles = append(fw.Principles, p)
		}
	}
	out, err := json.MarshalIndent(fw, "", " ")
	if err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile("framework.json", append(out, '\n'), 0o644); err != nil {
		log.Fatal(err)
	}
	log.Printf("%d principles, version %s", len(fw.Principles), fw.Version)
}

func statements(a *essentials.Action, parts []part) {
	for _, p := range parts {
		s := essentials.Statement{ID: strings.TrimPrefix(p.ID, a.ID+"."), Text: p.Prose}
		switch p.Class {
		case "essentials-action":
			a.Text = p.Prose
		case "not-effective-indicator-statement":
			a.NotEffective = append(a.NotEffective, s)
		case "partially-effective-indicator-statement":
			a.PartiallyEffective = append(a.PartiallyEffective, s)
		case "fully-effective-indicator-statement":
			a.FullyEffective = append(a.FullyEffective, s)
		}
		statements(a, p.Parts)
	}
}

func references(m mappings) map[string][]essentials.Reference {
	titles := map[string]string{}
	for _, r := range m.Collection.BackMatter.Resources {
		titles["#"+r.UUID] = r.Title
	}
	out := map[string][]essentials.Reference{}
	for _, f := range frameworks {
		found := false
		for _, mp := range m.Collection.Mappings {
			if !strings.Contains(titles[mp.Target.Href], f.in) {
				continue
			}
			found = true
			byAction := map[string][]string{}
			for _, x := range mp.Maps {
				id := x.Targets[0].ID
				if strings.HasPrefix(id, "ism-") {
					id = strings.ToUpper(id)
				}
				byAction[x.Sources[0].ID] = append(byAction[x.Sources[0].ID], id)
			}
			for action, ids := range byAction {
				out[action] = append(out[action], essentials.Reference{Framework: f.name, Controls: ids})
			}
		}
		if !found {
			log.Fatalf("nothing is mapped to %s", f.in)
		}
	}
	if len(m.Collection.Mappings) != len(frameworks) {
		log.Fatalf("ASD now maps to %d frameworks, and this knows %d", len(m.Collection.Mappings), len(frameworks))
	}
	return out
}

func read(path string, into any) {
	data, err := os.ReadFile(path)
	if err == nil {
		err = json.Unmarshal(data, into)
	}
	if err != nil {
		log.Fatal(err)
	}
}
