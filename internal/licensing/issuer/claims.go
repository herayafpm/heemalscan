package issuer

import (
	"slices"
	"time"

	"github.com/herayafpm/heemalscan/internal/licensing"
)

func nextClaims(in Change, event Event, previous licensing.Claims, now time.Time) (licensing.Claims, error) {
	if in.Kind == "revoke" {
		return previous, nil
	}
	next := previous
	next.Version = licensing.Version
	next.LicenseID = event.LicenseID
	next.Revision = event.Revision
	next.IssuedAt = event.RecordedAt
	next.KeyID = event.KeyID
	next.ValidFrom = event.RecordedAt
	if in.Kind == "transfer" {
		if in.Binding == previous.Binding {
			return next, ErrConflict
		}
		next.Binding = in.Binding
		if previous.ValidFrom > next.ValidFrom {
			next.ValidFrom = previous.ValidFrom
		}
		return next, nil
	}

	if in.Kind == "issue" {
		next.CustomerID = in.CustomerID
		next.Binding = in.Binding
		next.Features = []string{}
		if in.Plan == "" || (in.MaxAgents == nil && in.Plan != licensing.Trial) {
			return next, licensing.ErrInvalid
		}
		if in.Plan == licensing.Trial {
			next.MaxAgents = licensing.MaxTrialAgents
			next.ExpiresAt = now.Add(licensing.MaxTrialDuration).Format(time.RFC3339)
		}
	}
	if in.Kind == "renew" {
		if previous.ValidFrom > next.ValidFrom {
			next.ValidFrom = previous.ValidFrom
		}
		if in.Plan == licensing.Trial || (previous.Plan == licensing.Trial && in.Plan == "") {
			return next, ErrConflict
		}
		if in.Plan == licensing.Perpetual && previous.Plan != licensing.Perpetual {
			next.ExpiresAt = ""
		}
	}
	if in.Plan != "" {
		next.Plan = in.Plan
	}
	if in.MaxAgents != nil {
		next.MaxAgents = *in.MaxAgents
	}
	if in.Features != nil {
		next.Features = slices.Clone(in.Features)
		slices.Sort(next.Features)
	}
	if in.ValidFrom != "" {
		next.ValidFrom = in.ValidFrom
	}
	if in.ExpiresAt != nil {
		next.ExpiresAt = *in.ExpiresAt
	}
	if in.UpdatesUntil != "" {
		next.UpdatesUntil = in.UpdatesUntil
	} else if in.Kind == "issue" && next.Plan == licensing.Trial {
		next.UpdatesUntil = next.ExpiresAt
	}
	return next, nil
}
