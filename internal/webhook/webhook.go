// Package webhook signs and verifies envfront webhook deliveries.
//
// Header: X-Envfront-Signature: t=<unix>,v1=<hex hmac-sha256(secret, "<t>.<body>")>
// Receivers must reject deliveries whose timestamp is outside the tolerance
// window (default 5 minutes) to blunt replays.
package webhook

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Header is the HTTP header carrying the signature.
const Header = "X-Envfront-Signature"

// DefaultTolerance is the accepted clock drift between sender and receiver.
const DefaultTolerance = 5 * time.Minute

var (
	ErrBadHeader = errors.New("webhook: malformed signature header")
	ErrExpired   = errors.New("webhook: timestamp outside tolerance")
	ErrMismatch  = errors.New("webhook: signature mismatch")
)

func mac(secret string, t int64, body []byte) []byte {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte(strconv.FormatInt(t, 10)))
	m.Write([]byte("."))
	m.Write(body)
	return m.Sum(nil)
}

// Sign renders the header value for body at time t.
func Sign(secret string, t int64, body []byte) string {
	return fmt.Sprintf("t=%d,v1=%s", t, hex.EncodeToString(mac(secret, t, body)))
}

// Parse splits a header value into its timestamp and v1 signatures.
func Parse(header string) (int64, [][]byte, error) {
	var t int64
	var haveT bool
	var sigs [][]byte
	for _, part := range strings.Split(header, ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			return 0, nil, ErrBadHeader
		}
		switch strings.TrimSpace(k) {
		case "t":
			n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
			if err != nil {
				return 0, nil, ErrBadHeader
			}
			t, haveT = n, true
		case "v1":
			b, err := hex.DecodeString(strings.TrimSpace(v))
			if err != nil || len(b) != sha256.Size {
				return 0, nil, ErrBadHeader
			}
			sigs = append(sigs, b)
		}
	}
	if !haveT || len(sigs) == 0 {
		return 0, nil, ErrBadHeader
	}
	return t, sigs, nil
}

// Verify checks header against body. tolerance <= 0 disables the timestamp
// check (offline debugging only).
func Verify(secret, header string, body []byte, now time.Time, tolerance time.Duration) error {
	t, sigs, err := Parse(header)
	if err != nil {
		return err
	}
	if tolerance > 0 {
		d := now.Sub(time.Unix(t, 0))
		if d < 0 {
			d = -d
		}
		if d > tolerance {
			return fmt.Errorf("%w: t=%d, now=%d", ErrExpired, t, now.Unix())
		}
	}
	want := mac(secret, t, body)
	for _, s := range sigs {
		if hmac.Equal(s, want) {
			return nil
		}
	}
	return ErrMismatch
}
