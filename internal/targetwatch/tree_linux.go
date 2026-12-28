// Package targetwatch keeps filesystem event handling inside a pinned Linux target.
package targetwatch

import (
	"context"
	"errors"
	"io"
	"os"
	"path"

	"github.com/herayafpm/heemalscan/internal/targetpath"
)

const maxTreeEntries = 200000
const maxTreeDepth = 64

var ErrTreeLimit = errors.New("batas cakupan direktori tercapai")

func Excluded(exclusions []string, relative string) bool {
	for _, prefix := range exclusions {
		if targetpath.Within(prefix, relative) {
			return true
		}
	}
	return false
}

// Walk streams directory entries. Every directory is opened against the original root.
func Walk(ctx context.Context, root *os.File, exclusions []string, directory func(string, *os.File),
	file func(string) error) (incomplete bool, err error) {
	var entries int
	var walk func(string, int) error
	walk = func(relative string, depth int) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if depth > maxTreeDepth {
			incomplete = true
			return nil
		}
		current, err := targetpath.OpenDirectory(int(root.Fd()), relative)
		if err != nil {
			incomplete = true
			if relative == "" {
				return err
			}
			return nil
		}
		defer current.Close()
		if directory != nil {
			directory(relative, current)
		}
		for {
			children, readErr := current.ReadDir(64)
			for _, child := range children {
				if err := ctx.Err(); err != nil {
					return err
				}
				entries++
				if entries > maxTreeEntries {
					return ErrTreeLimit
				}
				name := path.Join(relative, child.Name())
				if !targetpath.Relative(name) {
					incomplete = true
					continue
				}
				if Excluded(exclusions, name) {
					continue
				}
				switch {
				case child.IsDir():
					err = walk(name, depth+1)
				case child.Type().IsRegular():
					err = file(name)
				default:
					incomplete = true
				}
				if err != nil {
					return err
				}
			}
			if errors.Is(readErr, io.EOF) {
				return nil
			}
			if readErr != nil {
				incomplete = true
				if relative == "" {
					return readErr
				}
				return nil
			}
		}
	}
	err = walk("", 0)
	return incomplete || err != nil, err
}
