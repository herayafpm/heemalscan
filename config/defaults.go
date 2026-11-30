// Package config carries the versioned product defaults used by the server.
package config

import _ "embed"

//go:embed defaults.example.json
var example string

func Example() string { return example }
