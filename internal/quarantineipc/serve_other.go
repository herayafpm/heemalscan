//go:build !linux

package quarantineipc

import "context"

func Serve(context.Context, Options) error { return ErrUnavailable }
