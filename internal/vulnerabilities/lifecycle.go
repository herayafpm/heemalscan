package vulnerabilities

import (
	"regexp"
	"time"
)

type Runtime struct {
	Ecosystem string `json:"ecosystem"`
	Version   string `json:"version"`
	Source    string `json:"evidence_source"`
	Location  string `json:"evidence_location"`
	End       string `json:"support_until,omitempty"`
	Status    string `json:"status"`
	Reference string `json:"reference,omitempty"`
}

// Dates are upstream schedules observed 2026-11-29. A month is not an exact cutoff.
var upstreamEnd = map[string]map[string]string{
	"php": {"5.6": "2018-12-31", "7.0": "2019-01-10", "7.1": "2019-12-01", "7.2": "2020-11-30", "7.3": "2021-12-06", "7.4": "2022-11-28",
		"8.0": "2023-11-26", "8.1": "2025-12-31", "8.2": "2026-12-31", "8.3": "2027-12-31", "8.4": "2028-12-31", "8.5": "2029-12-31", "8.6": "2030-12-31"},
	"node": {"16": "2023-09-11", "17": "2022-06-01", "18": "2025-04-30", "19": "2023-06-01", "20": "2026-04-30", "21": "2024-06-01", "22": "2027-04-30",
		"23": "2025-06-01", "24": "2028-04-30", "25": "2026-06-01", "26": "2029-04-30"},
	"python": {"2.7": "2020-01-01", "3.6": "2021-12-23", "3.7": "2023-06-27", "3.8": "2024-10-07", "3.9": "2025-10-31",
		"3.10": "2026-10-01", "3.11": "2027-10", "3.12": "2028-10", "3.13": "2029-10", "3.14": "2030-10", "3.15": "2031-10"},
}

var branchPattern = regexp.MustCompile(`^v?([0-9]+)\.([0-9]+)\.[0-9]+(.*)$`)

func markRuntime(runtime Runtime, now time.Time) Runtime {
	runtime.Status = "unknown"
	m := branchPattern.FindStringSubmatch(runtime.Version)
	if m == nil || (m[3] != "" && !vendorBuild.MatchString(m[3])) {
		return runtime
	}
	branch := m[1] + "." + m[2]
	if runtime.Ecosystem == "node" {
		branch = m[1]
	}
	runtime.End = upstreamEnd[runtime.Ecosystem][branch]
	if runtime.End == "" {
		return runtime
	}
	switch runtime.Ecosystem {
	case "php":
		runtime.Reference = "https://www.php.net/supported-versions.php"
	case "node":
		runtime.Reference = "https://github.com/nodejs/Release#release-schedule"
	case "python":
		runtime.Reference = "https://devguide.python.org/versions/"
	}
	date := now.UTC().Format("2006-01-02")
	if len(runtime.End) == 7 {
		date = date[:7]
		if date == runtime.End {
			return runtime
		}
	}
	if date > runtime.End {
		runtime.Status = "end_of_life"
		if runtime.Ecosystem == "php" {
			runtime.Reference = "https://www.php.net/eol.php"
		}
	} else {
		runtime.Status = "supported"
	}
	return runtime
}
