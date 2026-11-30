// Package web provides the compiled dashboard. Run npm run build:web before Go builds.
package web

import (
	"embed"
	"io/fs"
)

//go:embed dist
var compiled embed.FS

func Files() fs.FS {
	assets, err := fs.Sub(compiled, "dist")
	if err != nil {
		panic("embedded dashboard directory missing")
	}
	return assets
}
