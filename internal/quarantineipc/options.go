// Package quarantineipc owns the authenticated local quarantine protocol.
package quarantineipc

import "errors"

var ErrUnavailable = errors.New("helper karantina tidak tersedia")

type Options struct {
	Socket      string
	Manifest    string
	PeerUID     uint32
	GroupID     uint32
	Vault       string
	QuotaGiB    int
	DiskGiB     int
	DiskPercent int
}
