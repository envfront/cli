package webhook

import (
	"errors"
	"testing"
	"time"
)

// Pinned interop vector: secret "whsec_test", t=1730700000, body {"a":1}.
const vectorHex = "d34e3cd27bdeabf075ab87dad7ceea3973ab0305b85c3f43bd0f5fe8bde74e14"

func TestVector(t *testing.T) {
	body := []byte(`{"a":1}`)
	got := Sign("whsec_test", 1730700000, body)
	if got != "t=1730700000,v1="+vectorHex {
		t.Fatalf("sign: %s", got)
	}
	now := time.Unix(1730700010, 0)
	if err := Verify("whsec_test", got, body, now, DefaultTolerance); err != nil {
		t.Fatal(err)
	}
	if err := Verify("whsec_other", got, body, now, DefaultTolerance); !errors.Is(err, ErrMismatch) {
		t.Fatal("wrong secret:", err)
	}
	if err := Verify("whsec_test", got, []byte(`{"a":2}`), now, DefaultTolerance); !errors.Is(err, ErrMismatch) {
		t.Fatal("wrong body:", err)
	}
	if err := Verify("whsec_test", got, body, now.Add(time.Hour), DefaultTolerance); !errors.Is(err, ErrExpired) {
		t.Fatal("expired:", err)
	}
	if err := Verify("whsec_test", got, body, now.Add(time.Hour), 0); err != nil {
		t.Fatal("tolerance 0 must skip time check:", err)
	}
	// multiple v1 entries (rotation): any match passes
	rotated := "t=1730700000,v1=" + Sign("other", 1730700000, body)[len("t=1730700000,v1="):] + ",v1=" + vectorHex
	if err := Verify("whsec_test", rotated, body, now, DefaultTolerance); err != nil {
		t.Fatal("multi v1:", err)
	}
	for _, bad := range []string{"", "t=abc,v1=00", "v1=" + vectorHex, "t=1730700000", "t=1730700000,v1=zz"} {
		if err := Verify("whsec_test", bad, body, now, 0); !errors.Is(err, ErrBadHeader) {
			t.Fatalf("header %q: %v", bad, err)
		}
	}
}
