package issuer

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/herayafpm/heemalscan/internal/licensing"
)

func TestActivationCodeAndChallengeAreBound(t *testing.T) {
	ctx := context.Background()
	r, err := Open(ctx, filepath.Join(t.TempDir(), "seller.sqlite"), true)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	_, seller, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	pub, installation, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	_, other, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	binding, err := licensing.InstallationBinding(pub)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	event, err := r.Apply(ctx, Change{Kind: "issue", CustomerID: "fixture", Binding: binding, Plan: licensing.Trial, KeyID: "seller"}, seller, now)
	if err != nil {
		t.Fatal(err)
	}
	code, err := r.CreateCode(ctx, event.LicenseID, 1, time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	request := func(key ed25519.PrivateKey, at time.Time) licensing.ExchangeRequest {
		t.Helper()
		challenge, err := r.Challenge(ctx, at)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256([]byte(code))
		message := append([]byte("HeemalScan/installation-proof/v1\x00"+licensing.ActivatePath+"\x00"+challenge+"\x00"), sum[:]...)
		return licensing.ExchangeRequest{Subject: code, Proof: licensing.Proof{Challenge: challenge,
			PublicKey: key.Public().(ed25519.PublicKey), Signature: ed25519.Sign(key, message)}}
	}
	if _, err = r.Exchange(ctx, licensing.ActivatePath, request(other, now), now); !errors.Is(err, licensing.ErrCode) {
		t.Fatalf("different installation redeemed the code: %v", err)
	}
	expired := request(installation, now)
	if _, err = r.Exchange(ctx, licensing.ActivatePath, expired, now.Add(5*time.Minute)); !errors.Is(err, licensing.ErrCode) {
		t.Fatalf("stale challenge redeemed the code: %v", err)
	}
	valid := request(installation, now)
	result, err := r.Exchange(ctx, licensing.ActivatePath, valid, now)
	if err != nil || !bytes.Equal(result.License, event.License) {
		t.Fatalf("bound activation: %v", err)
	}
	if _, err = r.Exchange(ctx, licensing.ActivatePath, valid, now); !errors.Is(err, licensing.ErrCode) {
		t.Fatalf("replayed proof: %v", err)
	}
	if _, err = r.CreateCode(ctx, event.LicenseID, 1, time.Hour, now); !errors.Is(err, ErrConflict) {
		t.Fatalf("redeemed code was replaced: %v", err)
	}
	result, err = r.Exchange(ctx, licensing.ActivatePath, request(installation, now), now)
	if err != nil || !bytes.Equal(result.License, event.License) {
		t.Fatalf("same installation did not retrieve same artifact: %v", err)
	}
}
