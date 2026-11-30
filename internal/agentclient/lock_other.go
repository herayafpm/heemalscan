//go:build !linux

package agentclient

import (
	"errors"
	"os"
)

func lockState(_ *os.File) error {
	return errors.New("penyimpanan identitas agent didukung di Linux")
}
