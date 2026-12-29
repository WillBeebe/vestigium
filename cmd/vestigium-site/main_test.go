package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestValidateReport(t *testing.T) {
	tmp := t.TempDir()
	good := filepath.Join(tmp, "good.json")
	if err := os.WriteFile(good, []byte(`{"schema":"agent-report/v1","project":"vestigium","status":"ok","summary":"all passed","result":{"a":1}}`), 0600); err != nil {
		t.Fatal(err)
	}
	var out, errBuf bytes.Buffer
	if code := run([]string{"--validate-report", good, "--project", "vestigium", "--require-ok"}, &out, &errBuf); code != 0 {
		t.Fatalf("valid report rejected: %s", errBuf.String())
	}

	attn := filepath.Join(tmp, "attn.json")
	if err := os.WriteFile(attn, []byte(`{"schema":"agent-report/v1","project":"vestigium","status":"attention","summary":"needs review","result":{"a":1}}`), 0600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"--validate-report", attn, "--project", "vestigium"}, &out, &errBuf); code != 0 {
		t.Fatalf("attention report rejected when require-ok is false: %s", errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"--validate-report", attn, "--project", "vestigium", "--require-ok"}, &out, &errBuf); code == 0 {
		t.Fatalf("expected attention report to fail with --require-ok")
	}

	dup := filepath.Join(tmp, "dup.json")
	if err := os.WriteFile(dup, []byte(`{"schema":"agent-report/v1","project":"vestigium","status":"ok","status":"ok","summary":"x","result":{}}`), 0600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"--validate-report", dup, "--project", "vestigium"}, &out, &errBuf); code == 0 {
		t.Fatalf("expected duplicate key report to fail")
	}
}
