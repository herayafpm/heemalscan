package vulnerabilities

import (
	"cmp"
	"context"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/herayafpm/heemalscan/internal/agentlink"
	"github.com/herayafpm/heemalscan/internal/filepipe"
	"github.com/herayafpm/heemalscan/internal/inventory"
	"github.com/jackc/pgx/v5"
)

const maxImageMatches = 16
const maxImageVersions = 4

type ImageAssessment struct {
	Status    string       `json:"status"`
	CheckedAt *time.Time   `json:"checked_at,omitempty"`
	Catalog   []Catalog    `json:"catalog,omitempty"`
	Images    []ImageCheck `json:"images,omitempty"`
}

type ImageCheck struct {
	Status     string       `json:"status"`
	Matches    []ImageMatch `json:"matches"`
	MatchCount int          `json:"match_count"`
}

type ImageMatch struct {
	Ecosystem       string   `json:"ecosystem"`
	Package         string   `json:"package_name"`
	Advisory        string   `json:"advisory_id"`
	Status          string   `json:"applicability"`
	Severity        string   `json:"severity"`
	Versions        []string `json:"versions"`
	VersionCount    int      `json:"version_count"`
	FixedVersion    string   `json:"fixed_version,omitempty"`
	RelatedCVEs     []string `json:"related_cves,omitempty"`
	RelatedCVECount int      `json:"related_cve_count,omitempty"`
}

// AssessImage checks the locally active catalog without publishing an upload
// as a managed target or disclosing its inventory to external services.
func (s *Service) AssessImage(ctx context.Context, archive *filepipe.ImageArchive) (*ImageAssessment, error) {
	staleAfter, err := s.staleAfter(ctx)
	if err != nil {
		return nil, err
	}
	output := &ImageAssessment{Status: "complete"}
	var candidates map[packageKey][]candidate
	var limited bool
	states := map[string]string{}
	err = pgx.BeginTxFunc(ctx, s.db, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		catalog, _, err := catalogState(ctx, tx, staleAfter, true)
		if err != nil {
			return err
		}
		for _, source := range catalog {
			states[source.Ecosystem] = source.Status
		}
		ecosystems := map[string]bool{}
		keys := map[packageKey]bool{}
		var packages []inventory.ImagePackage
		for _, image := range archive.Images {
			if image.Inventory == nil {
				continue
			}
			for _, item := range image.Inventory.Packages {
				ecosystems[item.Ecosystem] = true
				key := packageKey{item.Ecosystem, item.Name}
				if state := states[item.Ecosystem]; (state == "available" || state == "stale") && !keys[key] {
					packages = append(packages, inventory.ImagePackage{Ecosystem: key.ecosystem, Name: key.name})
					keys[key] = true
				}
			}
		}
		for ecosystem := range ecosystems {
			state := states[ecosystem]
			if state == "" {
				state = "unavailable"
			}
			output.Catalog = append(output.Catalog, Catalog{ecosystem, state})
		}
		slices.SortFunc(output.Catalog, func(a, b Catalog) int { return cmp.Compare(a.Ecosystem, b.Ecosystem) })
		if len(packages) == 0 {
			return nil
		}
		candidates, limited, err = loadCandidates(ctx, tx, `
			SELECT DISTINCT ecosystem,heemalscan.inventory_package_key(ecosystem,name) AS key
			FROM jsonb_to_recordset($1::jsonb) AS pkg(ecosystem text,name text)`, packages)
		return err
	})
	if err != nil {
		return nil, err
	}
	covered := map[string]bool{}
	for _, source := range output.Catalog {
		covered[source.Ecosystem] = source.Status != "unavailable"
	}
	for _, image := range archive.Images {
		check := assessImageInventory(image.Inventory, states, covered, candidates, limited)
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if check.Status != "complete" {
			output.Status = "partial"
		}
		output.Images = append(output.Images, check)
	}
	if len(output.Images) == 0 {
		output.Status = "partial"
	}
	checked := time.Now().UTC()
	output.CheckedAt = &checked
	return output, nil
}

func assessImageInventory(items *inventory.ImageInventory, states map[string]string, covered map[string]bool, candidates map[packageKey][]candidate, limited bool) ImageCheck {
	check := ImageCheck{Status: "partial", Matches: []ImageMatch{}}
	if items == nil || len(items.Packages) == 0 {
		return check
	}
	packages := map[packageKey][]numberedComponent{}
	if items.Coverage == "complete" {
		check.Status = "complete"
	}
	for i, item := range items.Packages {
		key := packageKey{item.Ecosystem, item.Name}
		packages[key] = append(packages[key], numberedComponent{id: strconv.Itoa(i), Component: agentlink.Component{
			Ecosystem: item.Ecosystem, Name: item.Name, Version: item.Version, Source: "installed", Location: "image", Kind: "unknown",
		}})
		if states[item.Ecosystem] != "available" {
			check.Status = "partial"
		}
	}
	evaluated := evaluateInventory(packages, candidates, covered, false, limited)
	if evaluated.limited {
		check.Status = "partial"
	}
	slices.SortStableFunc(evaluated.groups, func(a, b evaluatedGroup) int {
		var scoreA, scoreB float64
		if a.Score != nil {
			scoreA = *a.Score
		}
		if b.Score != nil {
			scoreB = *b.Score
		}
		return cmp.Or(cmp.Compare(decisionRank(b.Status), decisionRank(a.Status)), cmp.Compare(severityOrder(b.Severity), severityOrder(a.Severity)),
			cmp.Compare(scoreB, scoreA), cmp.Compare(preferredAlias(a.Group), preferredAlias(b.Group)))
	})
	check.MatchCount = len(evaluated.groups)
	for _, group := range evaluated.groups[:min(len(evaluated.groups), maxImageMatches)] {
		item := ImageMatch{Ecosystem: group.Ecosystem, Package: group.Package, Advisory: preferredAlias(group.Group), Status: group.Status,
			Severity: group.Severity, Versions: []string{}}
		if group.Ecosystem == inventory.Ubuntu2604 {
			for _, id := range group.Aliases {
				if strings.HasPrefix(id, "CVE-") {
					item.RelatedCVECount++
					if len(item.RelatedCVEs) < 8 {
						item.RelatedCVEs = append(item.RelatedCVEs, id)
					}
				}
			}
		}
		if states[group.Ecosystem] == "available" {
			item.FixedVersion = group.FixedVersion
		}
		versions := map[string]bool{}
		for _, evidence := range group.matches {
			if evidence.evidence.Status == group.Status {
				versions[evidence.evidence.Version] = true
			}
		}
		for version := range versions {
			item.Versions = append(item.Versions, version)
		}
		slices.Sort(item.Versions)
		item.VersionCount = len(item.Versions)
		item.Versions = item.Versions[:min(len(item.Versions), maxImageVersions)]
		check.Matches = append(check.Matches, item)
	}
	return check
}
