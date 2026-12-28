package advisories

import (
	"strings"
	"testing"

	"github.com/herayafpm/heemalscan/internal/inventory"
)

const ubuntuOVALFixture = `<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5" xmlns:i="http://oval.mitre.org/XMLSchema/oval-definitions-5#independent">
<definitions><definition class="patch"><metadata><affected><platform>Ubuntu 26.04 LTS</platform></affected>
<reference source="USN" ref_id="USN-99999-1"/><reference source="CVE" ref_id="CVE-2026-99996"/>
<advisory><issued date="2026-01-01T00:00:00Z"/><severity>High</severity></advisory></metadata>
<criteria><criterion test_ref="fixture-test"/></criteria></definition></definitions>
<tests><i:textfilecontent54_test id="fixture-test" check="at least one" check_existence="at_least_one_exists">
<i:object object_ref="fixture-object"/><i:state state_ref="fixture-state"/></i:textfilecontent54_test></tests>
<objects><i:textfilecontent54_object id="fixture-object"><i:path>.</i:path><i:filename>manifest</i:filename>
<i:pattern operation="pattern match" var_check="at least one" var_ref="fixture-variable"/>
<i:instance operation="greater than or equal">1</i:instance></i:textfilecontent54_object></objects>
<states><i:textfilecontent54_state id="fixture-state"><i:subexpression datatype="debian_evr_string" operation="less than">1:2.0-1ubuntu0.26.04.2</i:subexpression></i:textfilecontent54_state></states>
<variables><constant_variable id="fixture-variable" datatype="string"><value>^libfixture\+\-(?::\w+|)\s+(.*)$</value></constant_variable></variables>
</oval_definitions>`

func TestUbuntuOVALReadsVendorImagePatchRules(t *testing.T) {
	rows, err := readUbuntuOVAL(t.Context(), strings.NewReader(ubuntuOVALFixture))
	if err != nil || len(rows) != 1 || len(rows[0].Affected) != 1 {
		t.Fatalf("unexpected patch catalog: %+v (%v)", rows, err)
	}
	row, rule := rows[0], rows[0].Affected[0]
	if row.ID != "USN-99999-1" || len(row.Aliases) != 1 || row.Aliases[0] != "CVE-2026-99996" ||
		len(row.Severity) != 1 || row.Severity[0] != (Severity{Type: "Ubuntu", Score: "high"}) ||
		rule.Package.Ecosystem != inventory.Ubuntu2604 || rule.Package.Name != "libfixture+-" ||
		rule.Ranges[0].Events[1]["fixed"] != "1:2.0-1ubuntu0.26.04.2" {
		t.Fatalf("patched Ubuntu binary was not projected: %+v", row)
	}
	for _, item := range [][2]string{{"Ubuntu 26.04 LTS", "Ubuntu 24.04 LTS"}, {`operation="less than"`, `operation="greater than"`},
		{`<criterion test_ref=`, `<criterion negate="true" test_ref=`}, {`^libfixture\+\-`, `^libfixture.*`}} {
		if _, err := readUbuntuOVAL(t.Context(), strings.NewReader(strings.Replace(ubuntuOVALFixture, item[0], item[1], 1))); err == nil {
			t.Fatalf("accepted unsupported OVAL input %q", item[1])
		}
	}
}
