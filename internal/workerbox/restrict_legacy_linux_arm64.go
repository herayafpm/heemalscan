//go:build linux && arm64

package workerbox

func legacyDeniedSyscalls() []uint32 { return nil }
