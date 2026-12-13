package vestigium

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
)

// PersistedGraph is the versioned on-disk JSON representation of a Graph.
type PersistedGraph struct {
	Schema string  `json:"schema"`
	Claims []Claim `json:"claims"`
}

// MarshalJSONGraph validates and serializes g into deterministic, indented
// versioned JSON.
func MarshalJSONGraph(g *Graph) ([]byte, error) {
	if g == nil {
		return nil, fmt.Errorf("%w: graph is nil", ErrInvalidInput)
	}
	if err := g.Validate(); err != nil {
		return nil, err
	}
	payload := PersistedGraph{
		Schema: SchemaVersion,
		Claims: g.List(),
	}
	data, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return nil, err
	}
	data = append(data, '\n')
	return data, nil
}

// UnmarshalJSONGraph strictly decodes and validates a versioned JSON graph.
func UnmarshalJSONGraph(data []byte) (*Graph, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, fmt.Errorf("%w: empty graph payload", ErrCorruptGraph)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()

	var payload PersistedGraph
	if err := dec.Decode(&payload); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCorruptGraph, err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, fmt.Errorf("%w: unexpected trailing data after JSON graph", ErrCorruptGraph)
	}
	if payload.Schema != SchemaVersion {
		return nil, fmt.Errorf("%w: got %q, want %q", ErrUnsupportedSchema, payload.Schema, SchemaVersion)
	}

	g := New()
	for _, raw := range payload.Claims {
		if _, exists := g.claims[raw.ID]; exists {
			return nil, fmt.Errorf("%w: duplicate claim id %q in persisted graph", ErrCorruptGraph, raw.ID)
		}
		c := cloneClaim(raw)
		if shaHex, err := NormalizeSHA256(c.EvidenceSHA256); err == nil {
			c.EvidenceSHA256 = shaHex
		}
		if !c.Expiry.IsZero() {
			c.Expiry = c.Expiry.UTC()
		}
		if !c.CreatedAt.IsZero() {
			c.CreatedAt = c.CreatedAt.UTC()
		}
		if !c.UpdatedAt.IsZero() {
			c.UpdatedAt = c.UpdatedAt.UTC()
		}
		if c.DependencySnapshots != nil {
			for k, snap := range c.DependencySnapshots {
				if shaHex, err := NormalizeSHA256(snap.EvidenceSHA256); err == nil {
					snap.EvidenceSHA256 = shaHex
					c.DependencySnapshots[k] = snap
				}
			}
		}
		g.claims[c.ID] = c
	}

	if err := g.Validate(); err != nil {
		return nil, err
	}

	// Normalize dependency slice order and reason order after validation.
	for id, c := range g.claims {
		slices.Sort(c.Dependencies)
		c.StaleReasons = dedupeAndSortReasons(c.StaleReasons)
		g.claims[id] = c
	}

	return g, nil
}

// Save atomically persists g as a versioned JSON file at path. It writes to a
// temporary file in the destination directory, fsyncs, closes, and atomically
// renames over path so readers never observe partial writes.
func Save(path string, g *Graph) error {
	if path == "" {
		return fmt.Errorf("%w: path must not be empty", ErrInvalidInput)
	}
	data, err := MarshalJSONGraph(g)
	if err != nil {
		return err
	}

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("vestigium: create parent directory: %w", err)
	}

	mode := os.FileMode(0o644)
	if info, err := os.Stat(path); err == nil {
		mode = info.Mode().Perm()
	}

	tmp, err := os.CreateTemp(dir, ".vestigium-*.tmp")
	if err != nil {
		return fmt.Errorf("vestigium: create temp file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("vestigium: write temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("vestigium: sync temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("vestigium: close temp file: %w", err)
	}
	if err := os.Chmod(tmpPath, mode); err != nil {
		return fmt.Errorf("vestigium: chmod temp file: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("vestigium: atomic rename: %w", err)
	}
	cleanup = false

	syncDir(dir)
	return nil
}

// Load reads and strictly validates a persisted JSON graph from path.
func Load(path string) (*Graph, error) {
	if path == "" {
		return nil, fmt.Errorf("%w: path must not be empty", ErrInvalidInput)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return UnmarshalJSONGraph(data)
}

// OpenOrCreate loads an existing graph from path, or returns a new empty Graph
// when path does not yet exist.
func OpenOrCreate(path string) (*Graph, error) {
	g, err := Load(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return New(), nil
		}
		return nil, err
	}
	return g, nil
}

func syncDir(dir string) {
	d, err := os.Open(dir)
	if err != nil {
		return
	}
	defer d.Close()
	_ = d.Sync()
}
