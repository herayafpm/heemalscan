package versioncmp

import "testing"

func TestDebianVersionOrdering(t *testing.T) {
	for _, test := range []struct{ left, right string }{
		{"1:9.0-9ubuntu1", "2:1.0-1ubuntu1"},
		{"1.0~rc1-1", "1.0-1"},
		{"1.0-1ubuntu0.26.04.9", "1.0-1ubuntu0.26.04.10"},
		{"1.0-1ubuntu1", "1.0-1ubuntu1+esm1"},
		{"1.0a", "1.0+"},
	} {
		if cmp, ok := Debian(test.left, test.right); !ok || cmp >= 0 {
			t.Fatalf("expected %q < %q", test.left, test.right)
		}
		if cmp, ok := Debian(test.right, test.left); !ok || cmp <= 0 {
			t.Fatalf("expected %q > %q", test.right, test.left)
		}
	}
	if cmp, ok := Debian("0:1.0-00", "1.0"); !ok || cmp != 0 {
		t.Fatal("zero epoch and zero revision must be equivalent to implicit zero")
	}
	for _, bad := range []string{"", "unknown", "1.0-", "1.0 invalid", "1:2.0-1:3", "9999999999:1"} {
		if DebianValid(bad) {
			t.Errorf("accepted invalid dpkg version %q", bad)
		}
	}
}
