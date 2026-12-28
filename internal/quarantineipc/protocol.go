package quarantineipc

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net"
	"regexp"
	"time"

	"github.com/herayafpm/heemalscan/internal/agentlink"
	"github.com/herayafpm/heemalscan/internal/targetpath"
)

type Request struct {
	Operation   string           `json:"operation"`
	TargetID    string           `json:"target_id,omitempty"`
	Relative    string           `json:"relative_path,omitempty"`
	ID          string           `json:"action_id,omitempty"`
	SHA256      string           `json:"sha256,omitempty"`
	Stamp       targetpath.Stamp `json:"stamp,omitempty,omitzero"`
	RuleID      string           `json:"rule_id,omitempty"`
	RuleVersion string           `json:"rule_version,omitempty"`
	QuotaGiB    int              `json:"quota_gib,omitempty"`
	ObjectID    string           `json:"object_id,omitempty"`
	ActorID     string           `json:"actor_id,omitempty"`
	Reason      string           `json:"reason,omitempty"`
}

type Outcome struct {
	ID     string `json:"id"`
	Status string `json:"status"`
	Reason string `json:"reason,omitempty"`
	Size   *int64 `json:"size_bytes,omitempty"`
}

const maxPacket = 32 * 1024

var digestPattern = regexp.MustCompile(`^[a-f0-9]{64}$`)
var rulePattern = regexp.MustCompile(`^[a-z][a-z0-9_.-]{0,63}$`)
var versionPattern = regexp.MustCompile(`^[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}$`)

func ActionID(target, relative, digest string, stamp targetpath.Stamp) string {
	input, _ := json.Marshal(struct {
		Target, Path, Hash string
		Stamp              targetpath.Stamp
	}{target, relative, digest, stamp})
	sum := sha256.Sum256(input)
	sum[6] = sum[6]&0x0f | 0x40
	sum[8] = sum[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", sum[:4], sum[4:6], sum[6:8], sum[8:10], sum[10:16])
}

func (r Request) valid() bool {
	return r.Operation == "quarantine" && agentlink.IDPattern.MatchString(r.ID) && agentlink.IDPattern.MatchString(r.TargetID) &&
		targetpath.Relative(r.Relative) && digestPattern.MatchString(r.SHA256) && r.Stamp.Inode != 0 &&
		r.Stamp.Size >= 0 && r.Stamp.Size <= 2<<30 && rulePattern.MatchString(r.RuleID) && versionPattern.MatchString(r.RuleVersion) &&
		r.QuotaGiB >= 1 && r.QuotaGiB <= 10000 && r.ID == ActionID(r.TargetID, r.Relative, r.SHA256, r.Stamp)
}

func Exchange(ctx context.Context, socket string, r Request) (Outcome, error) {
	var result Outcome
	if !targetpath.Absolute(socket) {
		return result, ErrUnavailable
	}
	payload, err := json.Marshal(r)
	if err != nil || len(payload) > maxPacket {
		return result, ErrUnavailable
	}
	dial := net.Dialer{Timeout: 2 * time.Second}
	conn, err := dial.DialContext(ctx, "unixpacket", socket)
	if err != nil {
		return result, ErrUnavailable
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	deadline := time.Now().Add(65 * time.Second)
	if limit, ok := ctx.Deadline(); ok && limit.Before(deadline) {
		deadline = limit
	}
	if conn.SetDeadline(deadline) != nil {
		return result, ErrUnavailable
	}
	if n, err := conn.Write(payload); err != nil || n != len(payload) {
		return result, ErrUnavailable
	}
	var buffer [maxPacket + 1]byte
	n, err := conn.Read(buffer[:])
	if err != nil || n > maxPacket || json.Unmarshal(buffer[:n], &result) != nil || result.ID != r.ID {
		return Outcome{}, ErrUnavailable
	}
	switch result.Status {
	case "contained", "partial", "failed", "pending", "not_found", "restored", "deleted":
		return result, nil
	}
	return Outcome{}, ErrUnavailable
}
