package main

import (
	"strings"
)

// ---------------------------------------------------------------------------
// MITRE ATT&CK technique descriptions (curated subset used by OWL tools).
// ---------------------------------------------------------------------------
var attckDB = map[string]string{
	"T1016":     "System Network Configuration Discovery",
	"T1040":     "Network Sniffing",
	"T1046":     "Network Service Discovery",
	"T1049":     "System Network Connections Discovery",
	"T1071":     "Application Layer Protocol",
	"T1071.004": "Application Layer Protocol: DNS",
	"T1090":     "Proxy",
	"T1095":     "Non-Application Layer Protocol",
	"T1098":     "Account Manipulation",
	"T1133":     "External Remote Services",
	"T1190":     "Exploit Public-Facing Application",
	"T1205":     "Traffic Signaling",
	"T1205.001": "Traffic Signaling: Port Knocking",
	"T1498":     "Network Denial of Service",
	"T1498.002": "Reflection Amplification",
	"T1499":     "Endpoint Denial of Service",
	"T1552":     "Unsecured Credentials",
	"T1557":     "Adversary-in-the-Middle",
	"T1557.002": "AiTM: ARP Cache Poisoning",
	"T1562":     "Impair Defenses",
	"T1571":     "Non-Standard Port",
	"T1572":     "Protocol Tunneling",
	"T1573":     "Encrypted Channel",
	"T1590":     "Gather Victim Network Information",
	"T1590.002": "Gather Victim Network Information: DNS",
	"T1595":     "Active Scanning",
	"T1595.001": "Active Scanning: Scanning IP Blocks",
	"T1599":     "Network Boundary Bridging",
	"T1600":     "Weaken Encryption",
}

func attckName(id string) string {
	if n, ok := attckDB[id]; ok {
		return n
	}
	return id
}

func attckTag(ids []string) string {
	if len(ids) == 0 {
		return ""
	}
	var parts []string
	for _, id := range ids {
		parts = append(parts, id+" ("+attckName(id)+")")
	}
	return strings.Join(parts, ", ")
}
