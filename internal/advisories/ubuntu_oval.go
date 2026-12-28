package advisories

import (
	"cmp"
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/herayafpm/heemalscan/internal/inventory"
	"github.com/herayafpm/heemalscan/internal/versioncmp"
)

const ubuntuSource = "ubuntu-2604-oci"
const maxOVALBytes = 64 << 20
const ovalDefinitions = "http://oval.mitre.org/XMLSchema/oval-definitions-5"
const ovalIndependent = ovalDefinitions + "#independent"

var ubuntuCVE = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`)
var ubuntuUSN = regexp.MustCompile(`^USN-[0-9]+-[0-9]+$`)
var ovalLiteral = regexp.MustCompile(`^(?:[a-z0-9-]|\\[.+-])+$`)
var ovalUnescape = strings.NewReplacer(`\.`, ".", `\-`, "-", `\+`, "+")

type ovalExtra struct{ XMLName xml.Name }

type ovalCriteria struct {
	Operator      string          `xml:"operator,attr"`
	Negate        string          `xml:"negate,attr"`
	Applicability string          `xml:"applicability_check,attr"`
	Tests         []ovalCriterion `xml:"criterion"`
	Groups        []ovalCriteria  `xml:"criteria"`
	Extra         []ovalExtra     `xml:",any"`
}

type ovalCriterion struct {
	Test          string `xml:"test_ref,attr"`
	Negate        string `xml:"negate,attr"`
	Applicability string `xml:"applicability_check,attr"`
}

type ovalReference struct {
	Source string `xml:"source,attr"`
	ID     string `xml:"ref_id,attr"`
}

type ovalDefinition struct {
	Class     string          `xml:"class,attr"`
	Platforms []string        `xml:"metadata>affected>platform"`
	Refs      []ovalReference `xml:"metadata>reference"`
	Issued    []struct {
		Date string `xml:"date,attr"`
	} `xml:"metadata>advisory>issued"`
	Priority string         `xml:"metadata>advisory>severity"`
	Criteria []ovalCriteria `xml:"criteria"`
}

type ovalTest struct {
	XMLName       xml.Name
	ID            string `xml:"id,attr"`
	Check         string `xml:"check,attr"`
	Existence     string `xml:"check_existence,attr"`
	StateOperator string `xml:"state_operator,attr"`
	Objects       []struct {
		Ref string `xml:"object_ref,attr"`
	} `xml:"object"`
	States []struct {
		Ref string `xml:"state_ref,attr"`
	} `xml:"state"`
	Extra []ovalExtra `xml:",any"`
}

type ovalObject struct {
	XMLName xml.Name
	ID      string `xml:"id,attr"`
	Path    string `xml:"path"`
	File    string `xml:"filename"`
	Pattern struct {
		Operation string `xml:"operation,attr"`
		Variable  string `xml:"var_ref,attr"`
		Check     string `xml:"var_check,attr"`
	} `xml:"pattern"`
	Instance struct {
		Value     string `xml:",chardata"`
		Operation string `xml:"operation,attr"`
	} `xml:"instance"`
	Extra []ovalExtra `xml:",any"`
}

type ovalState struct {
	XMLName xml.Name
	ID      string `xml:"id,attr"`
	Version []struct {
		Value     string `xml:",chardata"`
		Datatype  string `xml:"datatype,attr"`
		Operation string `xml:"operation,attr"`
		Variable  string `xml:"var_ref,attr"`
	} `xml:"subexpression"`
	Extra []ovalExtra `xml:",any"`
}

type ovalVariable struct {
	XMLName  xml.Name
	ID       string      `xml:"id,attr"`
	Datatype string      `xml:"datatype,attr"`
	Values   []string    `xml:"value"`
	Extra    []ovalExtra `xml:",any"`
}

type ubuntuOVAL struct {
	XMLName     xml.Name         `xml:"http://oval.mitre.org/XMLSchema/oval-definitions-5 oval_definitions"`
	Definitions []ovalDefinition `xml:"definitions>definition"`
	Tests       []ovalTest       `xml:"tests>textfilecontent54_test"`
	Objects     []ovalObject     `xml:"objects>textfilecontent54_object"`
	States      []ovalState      `xml:"states>textfilecontent54_state"`
	Variables   []ovalVariable   `xml:"variables>constant_variable"`
}

type ovalRule struct {
	packages []string
	fixed    string
}

func readUbuntuOVAL(ctx context.Context, input io.Reader) ([]Record, error) {
	bounded := &io.LimitedReader{R: contextReader{ctx: ctx, reader: input}, N: maxOVALBytes + 1}
	decoder := xml.NewDecoder(bounded)
	var feed ubuntuOVAL
	if err := decoder.Decode(&feed); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("%w (Ubuntu OVAL XML)", ErrInvalid)
	}
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			break
		}
		space, ok := token.(xml.CharData)
		if err != nil || !ok || strings.TrimSpace(string(space)) != "" {
			return nil, ErrInvalid
		}
	}
	if bounded.N == 0 || len(feed.Definitions) > 10000 || len(feed.Tests) > 20000 || len(feed.Objects) > 20000 ||
		len(feed.States) > 20000 || len(feed.Variables) > 20000 {
		return nil, ErrTooLarge
	}
	rules, err := feed.rules()
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	affected := 0
	records := make([]Record, 0, len(feed.Definitions))
	for _, definition := range feed.Definitions {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		record, err := definition.record(rules)
		if err != nil {
			return nil, err
		}
		if record.ID == "" {
			continue
		}
		if seen[record.ID] {
			return nil, ErrInvalid
		}
		seen[record.ID] = true
		affected += len(record.Affected)
		if affected > 100000 {
			return nil, ErrTooLarge
		}
		records = append(records, record)
	}
	if len(records) == 0 {
		return nil, ErrInvalid
	}
	slices.SortFunc(records, func(a, b Record) int { return cmp.Compare(a.ID, b.ID) })
	return records, nil
}

func (f ubuntuOVAL) rules() (map[string]ovalRule, error) {
	variables := map[string][]string{}
	for _, v := range f.Variables {
		if v.XMLName != (xml.Name{Space: ovalDefinitions, Local: "constant_variable"}) || v.Datatype != "string" || len(v.Extra) != 0 ||
			v.ID == "" || variables[v.ID] != nil || len(v.Values) == 0 || len(v.Values) > 4096 {
			return nil, fmt.Errorf("%w (Ubuntu OVAL variables)", ErrInvalid)
		}
		names := []string{}
		for _, value := range v.Values {
			pattern, ok := strings.CutSuffix(strings.TrimPrefix(value, "^"), `(?::\w+|)\s+(.*)$`)
			if !ok || !strings.HasPrefix(value, "^") || len(pattern) > 512 {
				return nil, fmt.Errorf("%w (Ubuntu OVAL package pattern)", ErrInvalid)
			}
			if strings.HasPrefix(pattern, "linux-image-") && !ovalLiteral.MatchString(pattern) {
				continue
			}
			if !ovalLiteral.MatchString(pattern) {
				return nil, fmt.Errorf("%w (Ubuntu OVAL package name)", ErrInvalid)
			}
			name := ovalUnescape.Replace(pattern)
			if len(name) < 2 || len(name) > 214 || name[0] < '0' || (name[0] > '9' && name[0] < 'a') || name[0] > 'z' {
				return nil, ErrInvalid
			}
			names = append(names, name)
		}
		variables[v.ID] = names
	}
	objects := map[string][]string{}
	for _, o := range f.Objects {
		names := variables[o.Pattern.Variable]
		if o.XMLName != (xml.Name{Space: ovalIndependent, Local: "textfilecontent54_object"}) || o.ID == "" || objects[o.ID] != nil || names == nil ||
			o.Path != "." || o.File != "manifest" || o.Pattern.Operation != "pattern match" || o.Pattern.Check != "at least one" ||
			o.Instance.Operation != "greater than or equal" || o.Instance.Value != "1" || len(o.Extra) != 0 {
			return nil, fmt.Errorf("%w (Ubuntu OVAL object)", ErrInvalid)
		}
		objects[o.ID] = names
	}
	states := map[string]string{}
	for _, s := range f.States {
		if s.XMLName != (xml.Name{Space: ovalIndependent, Local: "textfilecontent54_state"}) || s.ID == "" || states[s.ID] != "" ||
			len(s.Version) != 1 || len(s.Extra) != 0 {
			return nil, fmt.Errorf("%w (Ubuntu OVAL state)", ErrInvalid)
		}
		v := s.Version[0]
		if v.Operation != "less than" || v.Datatype != "debian_evr_string" || v.Variable != "" || !versioncmp.DebianValid(v.Value) {
			return nil, fmt.Errorf("%w (Ubuntu OVAL version rule)", ErrInvalid)
		}
		states[s.ID] = v.Value
	}
	rules := map[string]ovalRule{}
	for _, t := range f.Tests {
		if t.XMLName != (xml.Name{Space: ovalIndependent, Local: "textfilecontent54_test"}) || t.ID == "" || rules[t.ID].fixed != "" ||
			t.Check != "at least one" || t.Existence != "at_least_one_exists" || (t.StateOperator != "" && t.StateOperator != "AND") ||
			len(t.Objects) != 1 || len(t.States) != 1 || len(t.Extra) != 0 {
			return nil, fmt.Errorf("%w (Ubuntu OVAL test)", ErrInvalid)
		}
		names, fixed := objects[t.Objects[0].Ref], states[t.States[0].Ref]
		if names == nil || fixed == "" {
			return nil, fmt.Errorf("%w (Ubuntu OVAL test references)", ErrInvalid)
		}
		rules[t.ID] = ovalRule{names, fixed}
	}
	return rules, nil
}

func (c ovalCriteria) fixes(rules map[string]ovalRule, found map[string]string, depth int, remaining *int) bool {
	count := len(c.Tests) + len(c.Groups)
	if depth > 4 || count == 0 || count > 256 || len(c.Extra) != 0 || c.Applicability != "" || (c.Negate != "" && c.Negate != "false") ||
		(c.Operator != "OR" && !((c.Operator == "" || c.Operator == "AND") && count == 1)) {
		return false
	}
	for _, test := range c.Tests {
		rule, ok := rules[test.Test]
		*remaining -= len(rule.packages) + 1
		if !ok || *remaining < 0 || test.Applicability != "" || (test.Negate != "" && test.Negate != "false") {
			return false
		}
		for _, name := range rule.packages {
			addUbuntuFix(found, name, rule.fixed)
		}
	}
	for _, group := range c.Groups {
		if !group.fixes(rules, found, depth+1, remaining) {
			return false
		}
	}
	return true
}

func (d ovalDefinition) record(rules map[string]ovalRule) (Record, error) {
	if d.Class != "patch" || len(d.Platforms) != 1 || d.Platforms[0] != "Ubuntu 26.04 LTS" || len(d.Criteria) != 1 {
		return Record{}, fmt.Errorf("%w (Ubuntu 26.04 OVAL definition)", ErrInvalid)
	}
	fixes := map[string]string{}
	remaining := 20000
	if !d.Criteria[0].fixes(rules, fixes, 1, &remaining) {
		return Record{}, fmt.Errorf("%w (Ubuntu OVAL criteria)", ErrInvalid)
	}
	if len(fixes) == 0 {
		return Record{}, nil
	}
	if len(d.Issued) != 1 {
		return Record{}, fmt.Errorf("%w (Ubuntu OVAL notice date)", ErrInvalid)
	}
	issued, err := time.Parse(time.RFC3339, d.Issued[0].Date)
	if err != nil || issued.Year() < 1970 || len(d.Refs) > 4096 || len(fixes) > 4096 {
		return Record{}, fmt.Errorf("%w (Ubuntu OVAL notice metadata)", ErrInvalid)
	}
	record := Record{Modified: issued.UTC(), Aliases: []string{}, Severity: []Severity{}}
	for _, ref := range d.Refs {
		if ref.Source == "USN" && len(ref.ID) <= 128 && ubuntuUSN.MatchString(ref.ID) {
			if record.ID != "" {
				return Record{}, ErrInvalid
			}
			record.ID = ref.ID
		}
		if ref.Source == "CVE" && len(ref.ID) <= 128 && ubuntuCVE.MatchString(ref.ID) {
			record.Aliases = append(record.Aliases, ref.ID)
		}
	}
	if record.ID == "" {
		return Record{}, ErrInvalid
	}
	priority := strings.ToLower(strings.TrimSpace(d.Priority))
	if priority == "negligible" {
		priority = "info"
	}
	if slices.Contains([]string{"critical", "high", "medium", "low", "info"}, priority) {
		record.Severity = append(record.Severity, Severity{Type: "Ubuntu", Score: priority})
	}
	slices.Sort(record.Aliases)
	record.Aliases = slices.Compact(record.Aliases)
	for name, fix := range fixes {
		record.Affected = append(record.Affected, Affected{Package: Package{Ecosystem: inventory.Ubuntu2604, Name: name},
			Ranges: []Range{{Type: "ECOSYSTEM", Events: []map[string]string{{"introduced": "0"}, {"fixed": fix}}}}})
	}
	slices.SortFunc(record.Affected, func(a, b Affected) int { return cmp.Compare(a.Package.Name, b.Package.Name) })
	return record, nil
}

func addUbuntuFix(fixes map[string]string, name, version string) {
	prior, exists := fixes[name]
	if !exists {
		fixes[name] = version
		return
	}
	if order, ok := versioncmp.Debian(version, prior); ok && order > 0 {
		fixes[name] = version
	}
}
