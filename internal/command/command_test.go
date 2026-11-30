package command

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestUnavailableComponentRefusesActions(t *testing.T) {
	for _, args := range [][]string{nil, {"scan"}, {"--delete", "/tmp/sample"}, {"--version", "extra"}} {
		var stdout, stderr bytes.Buffer
		if code := RunUnavailable("agent", args, &stdout, &stderr); code != 2 {
			t.Fatalf("unsupported operation returned %d", code)
		}
		if stdout.Len() != 0 || stderr.Len() == 0 {
			t.Fatal("unsupported operations must report failure on stderr")
		}
	}
	var stdout, stderr bytes.Buffer
	if code := RunUnavailable("agent", []string{"--version"}, &stdout, &stderr); code != 0 || !json.Valid(stdout.Bytes()) {
		t.Fatal("version command must return valid metadata")
	}
}
