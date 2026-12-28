package vulnerabilities

import (
	"cmp"
	"crypto/sha256"
	"encoding/json"
	"slices"
	"strings"

	"github.com/herayafpm/heemalscan/internal/advisories"
	"github.com/herayafpm/heemalscan/internal/agentlink"
	"github.com/herayafpm/heemalscan/internal/inventory"
)

const maxEvidence = 12000
const maxComparisons = 100000
const displayedEvidence = 48
const maxRuntimes = 100

type Evidence struct {
	Version  string `json:"version"`
	Source   string `json:"evidence_source"`
	Location string `json:"evidence_location"`
	Advisory string `json:"advisory_id"`
	Status   string `json:"applicability"`
	Reason   string `json:"reason"`
}

type Group struct {
	ID            string     `json:"id"`
	Ecosystem     string     `json:"ecosystem"`
	Package       string     `json:"package_name"`
	Advisory      string     `json:"advisory_id"`
	Aliases       []string   `json:"aliases"`
	Status        string     `json:"applicability"`
	Summary       string     `json:"summary"`
	Severity      string     `json:"severity"`
	Confidence    string     `json:"confidence"`
	Score         *float64   `json:"cvss_base,omitempty"`
	Evidence      []Evidence `json:"evidence"`
	EvidenceCount int        `json:"evidence_count"`
	FixedVersion  string     `json:"fixed_version,omitempty"`
}

type packageKey struct{ ecosystem, name string }
type numberedComponent struct {
	agentlink.Component
	id string
}
type candidate struct {
	revision, external string
	aliases            []string
	summary            string
	rootSeverity       []advisories.Severity
	rule               advisories.Affected
}
type match struct {
	component, revision string
	evidence            Evidence
}
type evaluatedGroup struct {
	Group
	anchor  string
	matches []match
}
type evaluation struct {
	groups    []evaluatedGroup
	uncovered int
	limited   bool
	runtimes  []Runtime
	packages  map[packageKey][]numberedComponent
	rules     map[packageKey][]candidate
	fresh     map[string]bool
}

func evaluateInventory(packages map[packageKey][]numberedComponent, candidates map[packageKey][]candidate, catalog map[string]bool, stale, limited bool) evaluation {
	out := evaluation{limited: limited, runtimes: []Runtime{}}
	var keys []packageKey
	for key := range packages {
		keys = append(keys, key)
	}
	slices.SortFunc(keys, func(a, b packageKey) int {
		if c := cmp.Compare(a.ecosystem, b.ecosystem); c != 0 {
			return c
		}
		return cmp.Compare(a.name, b.name)
	})
	remaining := maxEvidence
	comparisons := maxComparisons
	guidanceBudget := 10000
	for _, key := range keys {
		components := packages[key]
		if components[0].Kind == "runtime" {
			for _, c := range components {
				if len(out.runtimes) == maxRuntimes {
					out.limited = true
					break
				}
				out.runtimes = append(out.runtimes, Runtime{Ecosystem: c.Ecosystem, Version: c.Version, Source: c.Source, Location: c.Location})
			}
		}
		if !catalog[key.ecosystem] {
			out.uncovered++
			continue
		}
		for _, cluster := range clusterAdvisories(candidates[key]) {
			if remaining == 0 || comparisons == 0 {
				out.limited = true
				break
			}
			group, truncated := evaluateGroup(key, cluster, components, stale, remaining, &comparisons)
			if truncated {
				out.limited = true
			}
			if group.EvidenceCount == 0 {
				continue
			}
			remaining -= group.EvidenceCount
			if group.Status == affected && !truncated {
				group.FixedVersion = suggestedFix(key, cluster, group.matches, &guidanceBudget)
			}
			out.groups = append(out.groups, group)
		}
	}
	return out
}

func clusterAdvisories(rules []candidate) [][]candidate {
	parent := make([]int, len(rules))
	for i := range parent {
		parent[i] = i
	}
	root := func(i int) int {
		for parent[i] != i {
			parent[i] = parent[parent[i]]
			i = parent[i]
		}
		return i
	}
	byID := map[string]int{}
	for i, c := range rules {
		identities := []string{c.external}
		// A Canonical notice can address several CVEs in several packages.
		// Keep its CVE references for display without using them to merge notices.
		if c.rule.Package.Ecosystem != inventory.Ubuntu2604 {
			identities = append(identities, c.aliases...)
		}
		for _, alias := range identities {
			if prior, ok := byID[alias]; ok {
				parent[root(i)] = root(prior)
			} else {
				byID[alias] = i
			}
		}
	}
	byRoot := map[int]int{}
	var clusters [][]candidate
	for i, c := range rules {
		r := root(i)
		k, ok := byRoot[r]
		if !ok {
			k = len(clusters)
			byRoot[r] = k
			clusters = append(clusters, nil)
		}
		clusters[k] = append(clusters[k], c)
	}
	return clusters
}

func evaluateGroup(key packageKey, rules []candidate, components []numberedComponent, stale bool, capacity int, comparisons *int) (evaluatedGroup, bool) {
	group := evaluatedGroup{Group: Group{Ecosystem: key.ecosystem, Package: key.name, Status: unknown, Confidence: "low", Evidence: []Evidence{}}}
	type pair struct{ component, revision string }
	index := map[pair]int{}
	aliases := map[string]bool{}
	truncated := false
	scoreRank := -1
	var vendorPriority string
	for _, c := range rules {
		aliases[c.external] = true
		for _, alias := range c.aliases {
			aliases[alias] = true
		}
	}
evaluate:
	for _, c := range rules {
		score := greatestScore(c.rootSeverity, c.rule.Severity)
		var priority string
		if key.ecosystem == inventory.Ubuntu2604 {
			priority = ubuntuPriority(c.rootSeverity)
		}
		for _, installed := range components {
			if *comparisons == 0 {
				truncated = true
				break evaluate
			}
			*comparisons--
			outcome := assess(key.ecosystem, installed.Version, c.rule)
			if outcome.status == notAffected {
				continue
			}
			if stale && outcome.status == affected {
				outcome = decision{unknown, "stale_inventory"}
			}
			p := pair{installed.id, c.revision}
			slot, exists := index[p]
			if !exists && len(group.matches) >= capacity {
				truncated = true
				continue
			}
			rank := decisionRank(outcome.status)
			if rank > scoreRank {
				group.Score = score
				vendorPriority = priority
				scoreRank = rank
			} else if rank == scoreRank && score != nil && (group.Score == nil || *score > *group.Score) {
				group.Score = score
			}
			if rank == scoreRank && severityOrder(priority) > severityOrder(vendorPriority) {
				vendorPriority = priority
			}
			if exists && decisionRank(group.matches[slot].evidence.Status) >= rank {
				continue
			}
			value := match{component: installed.id, revision: c.revision, evidence: Evidence{Version: installed.Version, Source: installed.Source,
				Location: installed.Location, Advisory: c.external, Status: outcome.status, Reason: outcome.reason}}
			if exists {
				group.matches[slot] = value
			} else {
				index[p] = len(group.matches)
				group.matches = append(group.matches, value)
			}
			if group.Advisory == "" || rank > decisionRank(group.Status) ||
				(outcome.status == group.Status && group.Summary == "" && c.summary != "") {
				group.Advisory, group.Summary, group.Status = c.external, c.summary, outcome.status
			}
			if outcome.status == affected {
				if installed.Source == "installed" {
					group.Confidence = "high"
				} else if group.Confidence == "low" {
					group.Confidence = "medium"
				}
			}
		}
	}
	if len(group.matches) == 0 {
		return group, truncated
	}
	for alias := range aliases {
		group.Aliases = append(group.Aliases, alias)
	}
	slices.Sort(group.Aliases)
	slices.SortStableFunc(group.matches, func(a, b match) int {
		if rank := cmp.Compare(decisionRank(b.evidence.Status), decisionRank(a.evidence.Status)); rank != 0 {
			return rank
		}
		// Present installed evidence before declarations when both are available.
		return cmp.Compare(b.evidence.Source, a.evidence.Source)
	})
	group.EvidenceCount = len(group.matches)
	for _, item := range group.matches[:min(len(group.matches), displayedEvidence)] {
		group.Evidence = append(group.Evidence, item.evidence)
	}
	group.Severity = severity(group.Score)
	if vendorPriority != "" {
		group.Severity = vendorPriority
	}
	return group, truncated
}

func preferredAlias(g Group) string {
	if g.Ecosystem == inventory.Ubuntu2604 {
		return g.Advisory
	}
	for _, alias := range g.Aliases {
		if strings.HasPrefix(alias, "CVE-") {
			return alias
		}
	}
	return g.Aliases[0]
}

func groupDigest(g Group) []byte {
	data, _ := json.Marshal([]string{"dependency_vulnerability", g.Ecosystem, g.Package, preferredAlias(g)})
	digest := sha256.Sum256(data)
	return digest[:]
}
