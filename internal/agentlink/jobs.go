package agentlink

import (
	"crypto/rand"
	"fmt"
	"time"
)

const SequenceMax = 9007199254740991

func NewID() string {
	var id [16]byte
	rand.Read(id[:])
	id[6] = (id[6] & 0x0f) | 0x40
	id[8] = (id[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", id[:4], id[4:6], id[6:8], id[8:10], id[10:])
}

type Job struct {
	ID              string    `json:"id"`
	TargetID        string    `json:"target_id"`
	Status          string    `json:"status"`
	Profile         string    `json:"profile"`
	Origin          string    `json:"origin"`
	ErrorCode       string    `json:"error_code,omitempty"`
	CancelRequested bool      `json:"cancel_requested"`
	CreatedAt       time.Time `json:"created_at"`
	FilesProcessed  int64     `json:"files_processed"`
}

type JobPage struct {
	Items      []Job  `json:"items"`
	NextCursor string `json:"next_cursor,omitempty"`
}

type Claim struct {
	AvailableSlots int `json:"available_slots"`
}

type Lease struct {
	JobID     string    `json:"job_id"`
	TargetID  string    `json:"target_id"`
	Attempt   int       `json:"attempt"`
	Token     string    `json:"lease_token"`
	ExpiresAt time.Time `json:"lease_expires_at"`
	Deadline  time.Time `json:"deadline"`
	Profile   string    `json:"profile"`
}

type Progress struct {
	Attempt        int    `json:"attempt"`
	Token          string `json:"lease_token"`
	Status         string `json:"status"`
	ErrorCode      string `json:"error_code,omitempty"`
	FilesProcessed int64  `json:"files_processed"`
}

type ProgressAck struct {
	CancelRequested bool       `json:"cancel_requested"`
	ExpiresAt       *time.Time `json:"lease_expires_at,omitempty"`
}

type Event struct {
	ID         string    `json:"id"`
	Sequence   int64     `json:"sequence"`
	Kind       string    `json:"kind"`
	OccurredAt time.Time `json:"occurred_at"`
	TargetID   string    `json:"target_id"`
	Payload    Outcome   `json:"payload"`
}

type Outcome struct {
	JobID          string     `json:"job_id,omitempty"`
	Attempt        int        `json:"attempt,omitempty"`
	Token          string     `json:"lease_token,omitempty"`
	ScheduleID     string     `json:"schedule_id,omitempty"`
	ScheduledAt    *time.Time `json:"scheduled_at,omitempty"`
	Profile        string     `json:"profile,omitempty"`
	Status         string     `json:"status"`
	ErrorCode      string     `json:"error_code,omitempty"`
	FilesProcessed int64      `json:"files_processed"`
}

type EventBatch struct {
	SchemaVersion int     `json:"schema_version"`
	Events        []Event `json:"events"`
}

type EventAck struct {
	EventIDs      []string `json:"event_ids"`
	StaleEventIDs []string `json:"stale_event_ids,omitempty"`
}

func ValidProfile(profile string) bool { return profile == "quick" || profile == "full" }

func Terminal(status string) bool {
	switch status {
	case "completed", "partial", "failed", "canceled":
		return true
	default:
		return false
	}
}
