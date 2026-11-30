package advisories

import (
	"compress/bzip2"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
)

type datasetInput struct {
	count int
	read  func(int) (Record, error)
}

func readDataset(ctx context.Context, staged *stagedArchive, feed Source) (datasetInput, error) {
	if feed.Name == ubuntuSource {
		reader := bzip2.NewReader(io.NewSectionReader(staged.file, 0, staged.size))
		records, err := readUbuntuOVAL(ctx, reader)
		if err != nil {
			return datasetInput{}, err
		}
		return datasetInput{len(records), func(i int) (Record, error) { return records[i], nil }}, nil
	}
	archive, err := openArchive(staged.file, staged.size, feed)
	if err != nil {
		return datasetInput{}, err
	}
	return datasetInput{len(archive.entries), func(i int) (Record, error) {
		return readRecord(ctx, archive.entries[i], feed)
	}}, nil
}

type stagedArchive struct {
	file   *os.File
	size   int64
	digest string
}

func (s *stagedArchive) close() {
	_ = s.file.Close()
	_ = os.Remove(s.file.Name())
}

type contextReader struct {
	ctx    context.Context
	reader io.Reader
}

func (r contextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.reader.Read(p)
}

func stageArchive(ctx context.Context, input io.Reader, limit int64) (*stagedArchive, error) {
	file, err := os.CreateTemp("", "heemalscan-advisory-*.zip")
	if err != nil {
		return nil, err
	}
	s := &stagedArchive{file: file}
	succeeded := false
	defer func() {
		if !succeeded {
			s.close()
		}
	}()
	digest := sha256.New()
	reader := contextReader{ctx: ctx, reader: io.LimitReader(input, limit+1)}
	s.size, err = io.Copy(io.MultiWriter(file, digest), reader)
	if err != nil {
		return nil, err
	}
	if s.size > limit {
		return nil, ErrTooLarge
	}
	if s.size == 0 {
		return nil, ErrInvalid
	}
	s.digest = hex.EncodeToString(digest.Sum(nil))
	succeeded = true
	return s, nil
}
