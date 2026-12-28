//go:build !linux || (!amd64 && !arm64)

package uploads

import "os"

func openStorage(string) (*storage, error)            { return nil, ErrStorage }
func (*storage) create(string) (*os.File, error)      { return nil, ErrStorage }
func (*storage) open(string, int64) (*os.File, error) { return nil, ErrStorage }
func (*storage) remove(string) error                  { return ErrStorage }
func (*storage) hasSpace(int64, int, int) bool        { return false }
