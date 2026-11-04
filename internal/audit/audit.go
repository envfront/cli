// Package audit verifies the public chain and tracks locally observed heads.
package audit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"

	"github.com/feenv/frontend-env-cli/internal/api"
	"github.com/feenv/frontend-env/backend/pkg/bundle"
)

// Head is the last release observed locally for pid/env.
type Head struct {
	Version int64  `json:"version"`
	Hash    string `json:"hash"`
}

// Heads maps "pid/env" -> Head.
type Heads map[string]Head

func HeadsPath(home string) string { return filepath.Join(home, "heads.json") }

func LoadHeads(home string) (Heads, error) {
	h := Heads{}
	b, err := os.ReadFile(HeadsPath(home))
	if err != nil {
		if os.IsNotExist(err) {
			return h, nil
		}
		return nil, err
	}
	if len(b) == 0 {
		return h, nil
	}
	return h, json.Unmarshal(b, &h)
}

func (h Heads) Save(home string) error {
	if err := os.MkdirAll(home, 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(h, "", "  ")
	if err != nil {
		return err
	}
	// temp file + rename: a crash mid-write must not leave a truncated heads
	// file, which would silently drop the rollback floor.
	tmp, err := os.CreateTemp(home, ".heads.*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		_ = os.Remove(name)
		return err
	}
	if _, err := tmp.Write(append(b, '\n')); err != nil {
		_ = tmp.Close()
		_ = os.Remove(name)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(name)
		return err
	}
	if err := os.Rename(name, HeadsPath(home)); err != nil {
		_ = os.Remove(name)
		return err
	}
	return nil
}

func Key(pid, env string) string { return pid + "/" + env }

// Observe records a newer head; returns ErrRollback-wrapped error if the
// observed version is lower than what was already seen.
func (h Heads) Observe(pid, env string, version int64, hash string) error {
	k := Key(pid, env)
	cur, ok := h[k]
	if ok && version < cur.Version {
		return fmt.Errorf("%w: server served v%d but v%d was already observed locally", bundle.ErrRollback, version, cur.Version)
	}
	if ok && version == cur.Version && cur.Hash != hash {
		return fmt.Errorf("%w: v%d hash changed (%s -> %s)", bundle.ErrBadChain, version, cur.Hash, hash)
	}
	h[k] = Head{Version: version, Hash: hash}
	return nil
}

// Result of one audit run.
type Result struct {
	Count    int
	Head     Head
	Previous *Head
	Pruned   int
	Verified int
}

// Run downloads the full chain, verifies it, and reconciles with heads.
func Run(ctx context.Context, cdn *api.CDN, pid, env string, keys bundle.KeySet, heads Heads) (*Result, error) {
	items, err := cdn.FullChain(ctx, pid, env)
	if err != nil {
		return nil, err
	}
	if err := bundle.VerifyChain(items, keys); err != nil {
		return nil, err
	}
	sort.Slice(items, func(i, j int) bool { return items[i].Version < items[j].Version })
	res := &Result{Count: len(items)}
	for _, it := range items {
		if it.Payload == "" {
			res.Pruned++
		} else {
			res.Verified++
		}
	}
	k := Key(pid, env)
	if prev, ok := heads[k]; ok {
		p := prev
		res.Previous = &p
		found := false
		for _, it := range items {
			if it.Version == prev.Version {
				found = true
				if it.Hash != prev.Hash {
					return nil, fmt.Errorf("%w: history rewritten: v%d hash was %s, server now says %s", bundle.ErrBadChain, prev.Version, prev.Hash, it.Hash)
				}
			}
		}
		if !found {
			return nil, fmt.Errorf("%w: server chain no longer contains v%d (observed locally with hash %s)", bundle.ErrBadChain, prev.Version, prev.Hash)
		}
	}
	if len(items) > 0 {
		last := items[len(items)-1]
		res.Head = Head{Version: last.Version, Hash: last.Hash}
		if err := heads.Observe(pid, env, last.Version, last.Hash); err != nil {
			return nil, err
		}
	}
	return res, nil
}

// IsVerificationError reports whether err should map to exit code 2.
func IsVerificationError(err error) bool {
	for _, target := range []error{bundle.ErrBadSig, bundle.ErrUnknownKey, bundle.ErrRollback, bundle.ErrBadChain, bundle.ErrMismatch, bundle.ErrFuture, bundle.ErrStale, bundle.ErrBadFormat} {
		if errors.Is(err, target) {
			return true
		}
	}
	return false
}
