package inventory

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"net/textproto"
	"regexp"
	"strings"

	"github.com/herayafpm/heemalscan/internal/versioncmp"
)

const Ubuntu2604 = "Ubuntu:26.04:LTS"
const ImageEtcOSRelease = "etc/os-release"
const ImageUsrOSRelease = "usr/lib/os-release"
const ImageDpkgStatus = "var/lib/dpkg/status"

var debPackageName = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]{1,213}$`)
var debArchitecture = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

func isUbuntu2604(data []byte) bool {
	fields := map[string]string{"ID": "ubuntu", "VERSION_ID": "26.04", "VERSION_CODENAME": "resolute"}
	seen := map[string]bool{}
	for line := range strings.SplitSeq(string(data), "\n") {
		name, value, ok := strings.Cut(strings.TrimSpace(line), "=")
		want, tracked := fields[name]
		if !ok || !tracked {
			continue
		}
		if seen[name] || (value != want && value != `"`+want+`"` && value != "'"+want+"'") {
			return false
		}
		seen[name] = true
	}
	return len(seen) == len(fields)
}

func ubuntuImagePackages(files []ImageMetadata) ([]ImagePackage, string) {
	var vendor, system, status *ImageMetadata
	for i := range files {
		switch files[i].Kind {
		case ImageEtcOSRelease:
			system = &files[i]
		case ImageUsrOSRelease:
			vendor = &files[i]
		case ImageDpkgStatus:
			status = &files[i]
		}
	}
	if system == nil || system.CanonicalLink {
		system = vendor
	}
	if system == nil || !isUbuntu2604(system.Data) {
		if status != nil {
			return nil, "distribution_unsupported"
		}
		return nil, ""
	}
	if status == nil || len(status.Data) == 0 {
		return nil, "os_package_metadata_missing"
	}
	return dpkgImagePackages(status.Data)
}

func dpkgImagePackages(data []byte) ([]ImagePackage, string) {
	var packages []ImagePackage
	var issue string
	seen := map[[2]string]bool{}
	reader := textproto.NewReader(bufio.NewReader(bytes.NewReader(data)))
	for {
		entry, err := reader.ReadMIMEHeader()
		if err != nil && !errors.Is(err, io.EOF) {
			return packages, "invalid_metadata"
		}
		if len(entry) != 0 {
			state := strings.Fields(entry.Get("Status"))
			switch {
			case len(entry["Status"]) != 1 || len(state) != 3:
				issue = "invalid_metadata"
			case state[2] == "installed":
				name, arch, version := entry.Get("Package"), entry.Get("Architecture"), entry.Get("Version")
				key := [2]string{name, arch}
				if state[1] != "ok" || len(entry["Package"]) != 1 || len(entry["Architecture"]) != 1 || len(entry["Version"]) != 1 ||
					!debPackageName.MatchString(name) || !debArchitecture.MatchString(arch) || !versioncmp.DebianValid(version) {
					issue = "invalid_metadata"
				} else if seen[key] {
					return nil, "invalid_metadata"
				} else {
					seen[key] = true
					if issue == "" && strings.HasPrefix(name, "linux-image-") {
						issue = "os_kernel_rules_unsupported"
					}
					if len(packages) <= MaxImagePackages {
						packages = append(packages, ImagePackage{Ecosystem: Ubuntu2604, Name: name, Version: version, Architecture: arch})
					}
				}
			}
		}
		if err != nil {
			break
		}
	}
	return packages, issue
}
