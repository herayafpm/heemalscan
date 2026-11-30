package schemaplan

import (
	"fmt"
	"strings"
	"testing"
)

func TestMigrationHistoryMustBeAnExactPrefix(t *testing.T) {
	first := fmt.Sprintf(`{"version":1,"name":"0001_initial.sql","checksum":"%s"}`, strings.Repeat("a", 64))
	second := fmt.Sprintf(`{"version":2,"name":"0002_auth.sql","checksum":"%s"}`, strings.Repeat("b", 64))
	base, err := Decode(strings.NewReader("[" + first + "]"))
	if err != nil {
		t.Fatal(err)
	}
	next, err := Decode(strings.NewReader("[" + first + "," + second + "]"))
	if err != nil {
		t.Fatal(err)
	}
	if !Prefix(base, next) || Prefix(next, base) {
		t.Fatal("compatibility was not append-only")
	}
	next[0].Checksum = next[1].Checksum
	if Prefix(base, next) {
		t.Fatal("legacy checksum change was accepted")
	}
	if _, err := Decode(strings.NewReader("[" + second + "]")); err == nil {
		t.Fatal("migration sequence with a gap was accepted")
	}
}
