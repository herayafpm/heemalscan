package uploads

import "os"

type storage struct {
	dir *os.File
}

func (s *storage) close() error { return s.dir.Close() }
