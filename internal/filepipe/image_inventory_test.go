package filepipe

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"testing"

	"github.com/herayafpm/heemalscan/internal/detect"
	"github.com/herayafpm/heemalscan/internal/inventory"
)

func TestUbuntuInventoryRespectsOSReleaseAndWhiteouts(t *testing.T) {
	var budget imageMetadataBudget
	base := budget.layer()
	add := func(layer *imageMetadataLayer, name string, body string, link string) {
		t.Helper()
		h := &tar.Header{Name: name, Size: int64(len(body)), Typeflag: tar.TypeReg}
		if link != "" {
			h.Typeflag, h.Linkname = tar.TypeSymlink, link
		}
		if _, err := layer.record(h, bytes.NewBufferString(body)); err != nil {
			t.Fatal(err)
		}
	}
	add(base, inventory.ImageUsrOSRelease, "ID=ubuntu\nVERSION_ID=\"26.04\"\nVERSION_CODENAME=resolute\n", "")
	add(base, inventory.ImageEtcOSRelease, "", "../usr/lib/os-release")
	add(base, inventory.ImageDpkgStatus, "Package: libfixture\nStatus: hold ok installed\nArchitecture: arm64\nVersion: 2:1.0-1ubuntu3\n\n"+
		"Package: removed-pkg\nStatus: deinstall ok config-files\nArchitecture: arm64\nVersion: 1.0\n\n", "")
	found := budget.packages("linux", []*imageMetadataLayer{base})
	want := inventory.ImagePackage{Ecosystem: inventory.Ubuntu2604, Name: "libfixture", Version: "2:1.0-1ubuntu3", Architecture: "arm64"}
	if found.Coverage != "complete" || !slices.Equal(found.Packages, []inventory.ImagePackage{want}) {
		t.Fatalf("unexpected dpkg inventory: %+v", found)
	}
	for _, file := range []struct{ path, body, link, issue string }{
		{"var/lib/dpkg/.wh.status", "", "", "os_package_metadata_missing"},
		{inventory.ImageEtcOSRelease, "", "../outside", "unsafe_metadata"},
		{inventory.ImageEtcOSRelease, "ID=ubuntu\nVERSION_ID=\"24.04\"\nVERSION_CODENAME=noble\n", "", "distribution_unsupported"},
	} {
		upper := budget.layer()
		add(upper, file.path, file.body, file.link)
		found := budget.packages("linux", []*imageMetadataLayer{base, upper})
		if found.Coverage != "partial" || len(found.Packages) != 0 || !slices.Contains(found.Issues, file.issue) {
			t.Fatalf("%s left an out-of-scope inventory: %+v", file.path, found)
		}
	}
}

func TestImageInventoryUsesVisibleVerifiedMetadata(t *testing.T) {
	engine, err := detect.Default()
	if err != nil {
		t.Fatal(err)
	}
	js := func(name, version string) []byte {
		return []byte(fmt.Sprintf(`{"name":%q,"version":%q}`, name, version))
	}
	py := func(name string) []byte {
		return []byte("Metadata-Version: 2.4\nName: " + name + "\nVersion: 1.0\n\nprivate-body-placeholder")
	}
	const composer = "private-project/vendor/composer/installed.json"
	base := imageFixtureTar(t,
		imageFixtureEntry{name: composer, body: []byte(`{"packages":[{"name":"local/fixture-base","version":"1.0.0"}]}`)},
		imageFixtureEntry{name: "private-project/node_modules/removed/package.json", body: js("removed", "1.0.0")},
		imageFixtureEntry{name: "shadow/node_modules/hidden/package.json", body: js("hidden", "1.0.0")},
		imageFixtureEntry{name: "lib/site-packages/hidden-1.0.dist-info/METADATA", body: py("hidden")})
	upper := imageFixtureTar(t,
		imageFixtureEntry{name: composer, body: []byte(`{"packages":[{"name":"local/fixture-upper","version":"2.0.0"}]}`)},
		imageFixtureEntry{name: "private-project/vendor/composer/.wh.installed.json"},
		imageFixtureEntry{name: "private-project/node_modules/.wh.removed"},
		imageFixtureEntry{name: "shadow", link: "/unopened"},
		imageFixtureEntry{name: "private-project/node_modules/@example/visible/package.json", body: js("@example/visible", "3.0.0")},
		imageFixtureEntry{name: "lib/site-packages/example-1.0.dist-info/METADATA", body: py("Example_Wheel")},
		imageFixtureEntry{name: "lib/site-packages/.wh..wh..opq"},
		imageFixtureEntry{name: "private-project/node_modules/link/package.json", link: "/unopened"},
		imageFixtureEntry{name: "private-project/requirements.txt", body: []byte("not-installed==1.0\n")})
	baseName := fmt.Sprintf("blobs/sha256/%x", sha256.Sum256(base))
	upperName := fmt.Sprintf("blobs/sha256/%x", sha256.Sum256(upper))
	for _, corrupt := range []bool{false, true} {
		upperDiff := sha256.Sum256(upper)
		if corrupt {
			upperDiff[0] ^= 1
		}
		config := []byte(fmt.Sprintf(`{"os":"linux","architecture":"amd64","rootfs":{"type":"layers","diff_ids":["sha256:%x","sha256:%x"]}}`, sha256.Sum256(base), upperDiff))
		configName := fmt.Sprintf("blobs/sha256/%x", sha256.Sum256(config))
		manifest := []byte(fmt.Sprintf(`[{"Config":%q,"Layers":[%q,%q]}]`, configName, baseName, upperName))
		archive := imageFixtureTar(t, imageFixtureEntry{name: "manifest.json", body: manifest},
			imageFixtureEntry{name: baseName, body: base}, imageFixtureEntry{name: upperName, body: upper},
			imageFixtureEntry{name: configName, body: config})
		result := InspectWithRules(bytes.NewReader(archive), int64(len(archive)), Limits{1, 1, 64, 5}, "image.tar", engine)
		if result.ImageArchive == nil || len(result.ImageArchive.Images) != 1 || result.ImageArchive.Images[0].Inventory == nil {
			t.Fatalf("missing image inventory: %+v", result)
		}
		found := result.ImageArchive.Images[0].Inventory
		if corrupt {
			if len(found.Packages) != 0 || !reflect.DeepEqual(found.Issues, []string{"image_layers_incomplete"}) {
				t.Fatalf("unverified upper layer left package claims: %+v", found)
			}
			continue
		}
		want := []inventory.ImagePackage{
			{Ecosystem: "Packagist", Name: "local/fixture-upper", Version: "2.0.0"},
			{Ecosystem: "PyPI", Name: "example-wheel", Version: "1.0"},
			{Ecosystem: "npm", Name: "@example/visible", Version: "3.0.0"},
		}
		if result.Status != "inspected" || found.Coverage != "partial" || !reflect.DeepEqual(found.Packages, want) ||
			!reflect.DeepEqual(found.Issues, []string{"unsafe_metadata"}) {
			t.Fatalf("unexpected projected image inventory: %+v (%s)", found, result.Reason)
		}
		encoded, err := json.Marshal(result)
		if err != nil || bytes.Contains(encoded, []byte("private-project")) || bytes.Contains(encoded, []byte("private-body-placeholder")) {
			t.Fatal("report disclosed archive paths or raw metadata")
		}
	}
}
