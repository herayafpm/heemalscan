//go:build !linux

package filepipe

import (
	"io"
	"os"
)

func stageZip(io.Reader) (*os.File, int64, error) { return nil, 0, stagingFailed }
