package cert

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestParseCertHTTPHandle(t *testing.T) {
	listing := "table inet filter {\n" +
		"    chain input { type filter hook input priority 0; policy accept; }\n" +
		"}\n" +
		"tcp dport 80 accept comment \"5gpn-cert-http\" handle 42\n" +
		"tcp dport 443 accept comment \"other\" handle 43\n"
	if got := parseCertHTTPHandle(listing); got != "42" {
		t.Errorf("parseCertHTTPHandle = %q, want 42", got)
	}
	if got := parseCertHTTPHandle("tcp dport 443 accept handle 7\n"); got != "" {
		t.Errorf("parseCertHTTPHandle without tag = %q, want empty", got)
	}
}

func TestOpenCertHTTPPort(t *testing.T) {
	ctx := context.Background()

	t.Run("nft path", func(t *testing.T) {
		m, exec, _, _, _ := testManager(t)
		if err := m.OpenCertHTTPPort(ctx); err != nil {
			t.Fatal(err)
		}
		if !exec.called("nft", "insert", "rule", "inet", "filter", "input", "tcp", "dport", "80", "accept", "comment", `"5gpn-cert-http"`) {
			t.Errorf("nft insert not called as expected; calls: %v", exec.argvList())
		}
	})

	t.Run("nft insert failure aborts", func(t *testing.T) {
		m, exec, _, _, _ := testManager(t)
		exec.runFunc = func(name string, args ...string) (string, error) {
			if name == "nft" && len(args) > 0 && args[0] == "insert" {
				return "", errors.New("exit status 1")
			}
			return "", nil
		}
		if err := m.OpenCertHTTPPort(ctx); err == nil {
			t.Error("expected error on nft insert failure")
		}
		if got, ok := exec.calledPrefix("iptables"); ok {
			t.Errorf("must not fall through to iptables after nft insert failure; saw %q", got)
		}
	})

	t.Run("iptables fallback when nft table missing", func(t *testing.T) {
		m, exec, _, _, _ := testManager(t)
		exec.runFunc = func(name string, args ...string) (string, error) {
			if name == "nft" {
				return "", errors.New("exit status 1") // no inet filter table
			}
			return "", nil
		}
		if err := m.OpenCertHTTPPort(ctx); err != nil {
			t.Fatal(err)
		}
		if !exec.called("iptables", "-I", "INPUT", "1", "-p", "tcp", "--dport", "80", "-m", "comment", "--comment", "5gpn-cert-http", "-j", "ACCEPT") {
			t.Errorf("iptables insert not called; calls: %v", exec.argvList())
		}
	})

	t.Run("neither tool available", func(t *testing.T) {
		m, exec, _, _, _ := testManager(t)
		delete(exec.lookPaths, "nft")
		delete(exec.lookPaths, "iptables")
		if err := m.OpenCertHTTPPort(ctx); err == nil {
			t.Error("expected error when neither nft nor iptables exists")
		}
	})
}

func TestCloseCertHTTPPort(t *testing.T) {
	ctx := context.Background()

	t.Run("deletes tagged nft rules until none left", func(t *testing.T) {
		m, exec, _, _, _ := testManager(t)
		listings := 0
		exec.runFunc = func(name string, args ...string) (string, error) {
			if name == "nft" && len(args) > 0 && args[0] == "--handle" {
				listings++
				if listings == 1 {
					return "tcp dport 80 accept comment \"5gpn-cert-http\" handle 42\n", nil
				}
				return "", nil // no more tagged rules
			}
			if name == "iptables" {
				return "", errors.New("exit status 1") // nothing to delete
			}
			return "", nil
		}
		m.CloseCertHTTPPort(ctx)
		if !exec.called("nft", "delete", "rule", "inet", "filter", "input", "handle", "42") {
			t.Errorf("nft delete handle 42 not called; calls: %v", exec.argvList())
		}
		if listings != 2 {
			t.Errorf("chain listed %d times, want 2 (one hit, one empty)", listings)
		}
	})

	t.Run("skips nft when table missing", func(t *testing.T) {
		m, exec, _, _, _ := testManager(t)
		exec.runFunc = func(name string, args ...string) (string, error) {
			if name == "nft" {
				return "", errors.New("exit status 1")
			}
			if name == "iptables" {
				return "", errors.New("exit status 1")
			}
			return "", nil
		}
		m.CloseCertHTTPPort(ctx) // must not panic or loop
		for _, got := range exec.argvList() {
			if strings.Contains(got, "--handle") {
				t.Errorf("should not list chain when table is missing; calls: %v", exec.argvList())
			}
		}
	})
}
