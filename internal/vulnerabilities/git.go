package vulnerabilities

import (
	"context"
	"encoding/json"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/herayafpm/heemalscan/internal/agentlink"
	"github.com/herayafpm/heemalscan/internal/inventory"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var pythonKeySeparator = regexp.MustCompile(`[._-]+`)

// ComponentMatch is one Git lockfile dependency matched to an active advisory.
type ComponentMatch struct {
	Ecosystem      string   `json:"ecosystem"`
	PackageName    string   `json:"package_name"`
	PackageVersion string   `json:"package_version"`
	Location       string   `json:"location"`
	DependencyKind string   `json:"dependency_kind"`
	AdvisoryID     string   `json:"advisory_id"`
	Aliases        []string `json:"aliases"`
	Summary        string   `json:"summary"`
	Severity       string   `json:"severity"`
	Applicability  string   `json:"applicability"`
	Confidence     string   `json:"confidence"`
	FixedVersion   string   `json:"fixed_version,omitempty"`
}

func packageKeyName(ecosystem, name string) string {
	switch ecosystem {
	case "PyPI":
		return strings.ToLower(pythonKeySeparator.ReplaceAllString(name, "-"))
	case "Packagist", "NuGet", "SwiftURL":
		return strings.ToLower(name)
	default:
		return name
	}
}

// MatchComponents evaluates Git lockfile inventory against active advisory datasets
// without persisting anything. Callers decide how to publish affected matches.
func MatchComponents(ctx context.Context, db *pgxpool.Pool, components []agentlink.Component) ([]ComponentMatch, error) {
	out := []ComponentMatch{}
	packages := map[packageKey][]numberedComponent{}
	type pair struct {
		Ecosystem string `json:"ecosystem"`
		Name      string `json:"name"`
	}
	var pairs []pair
	seenPairs := map[pair]bool{}
	nextID := 0
	for _, component := range components {
		if component.Kind == "runtime" || !inventory.ValidComponent(component) {
			continue
		}
		key := packageKey{ecosystem: component.Ecosystem, name: packageKeyName(component.Ecosystem, component.Name)}
		packages[key] = append(packages[key], numberedComponent{Component: component, id: strconv.Itoa(nextID)})
		nextID++
		entry := pair{Ecosystem: component.Ecosystem, Name: component.Name}
		if !seenPairs[entry] {
			seenPairs[entry] = true
			pairs = append(pairs, entry)
		}
	}
	if len(packages) == 0 {
		return out, nil
	}
	payload, err := json.Marshal(pairs)
	if err != nil {
		return out, err
	}
	err = pgx.BeginTxFunc(ctx, db, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		catalog, _, err := catalogState(ctx, tx, 365*24*time.Hour, false)
		if err != nil {
			return err
		}
		covered := map[string]bool{}
		for _, source := range catalog {
			covered[source.Ecosystem] = source.Status != "unavailable"
		}
		candidates, limited, err := loadCandidates(ctx, tx, `
			SELECT DISTINCT ecosystem,heemalscan.inventory_package_key(ecosystem,name) AS key
			FROM jsonb_to_recordset($1::jsonb) AS p(ecosystem text,name text)`, payload)
		if err != nil {
			return err
		}
		evaluated := evaluateInventory(packages, candidates, covered, false, limited)
		for _, group := range evaluated.groups {
			for _, evidence := range group.Evidence {
				if evidence.Status != affected && evidence.Status != unknown {
					continue
				}
				key := packageKey{ecosystem: group.Ecosystem, name: group.Package}
				name, kind := group.Package, "unknown"
				for _, component := range packages[key] {
					if component.Version == evidence.Version && component.Location == evidence.Location &&
						component.Source == evidence.Source {
						name, kind = component.Name, component.Kind
						break
					}
				}
				advisory := evidence.Advisory
				if advisory == "" {
					advisory = group.Advisory
				}
				fixed := ""
				if group.Status == affected {
					fixed = group.FixedVersion
				}
				out = append(out, ComponentMatch{
					Ecosystem: group.Ecosystem, PackageName: name, PackageVersion: evidence.Version,
					Location: evidence.Location, DependencyKind: kind, AdvisoryID: advisory,
					Aliases: append([]string{}, group.Aliases...), Summary: group.Summary,
					Severity: group.Severity, Applicability: evidence.Status,
					Confidence: group.Confidence, FixedVersion: fixed,
				})
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.SliceStable(out, func(i, j int) bool {
		left, right := out[i], out[j]
		for _, pair := range [][2]string{
			{left.Ecosystem, right.Ecosystem}, {left.PackageName, right.PackageName},
			{left.PackageVersion, right.PackageVersion}, {left.Location, right.Location},
			{left.AdvisoryID, right.AdvisoryID}, {left.Applicability, right.Applicability},
		} {
			if order := strings.Compare(pair[0], pair[1]); order != 0 {
				return order < 0
			}
		}
		return false
	})
	return out, nil
}
