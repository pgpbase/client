package keybase

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/keybase/client/go/kbfs/kbfscrypto"
	"github.com/keybase/client/go/kbfs/libkbfs"
	"github.com/keybase/client/go/libkb"
	"github.com/keybase/client/go/protocol/keybase1"
	jsonw "github.com/keybase/go-jsonw"
)

// customInstanceFile, in the app's home directory, points the app at a
// self-hosted Keybase-compatible server instead of keybase.io. The app's
// server picker writes it and restarts the process; Init reads it once.
const customInstanceFile = "custom_server.json"

// customInstance describes a self-hosted server. Servers publish it at
// /.well-known/keybase-instance.json.
type customInstance struct {
	Name string `json:"name"`
	// API is the API server URL, e.g. https://kb.example.com:3000.
	API string `json:"api"`
	// Push is the gregor (push + chat) URI, fmprpc+tls://host:port or
	// fmprpc://host:port.
	Push string `json:"push"`
	// BServer and MDServer are the KBFS block and metadata servers,
	// host:port. KBFS always speaks TLS.
	BServer  string `json:"bserver"`
	MDServer string `json:"mdserver"`
	// MerkleKIDs are the keys the server signs its merkle roots with.
	MerkleKIDs []string `json:"merkle_kids"`
	// CAPEM is the root certificate the instance's TLS endpoints chain to.
	// The client trusts only this root for them: KBFS and gregor have no
	// system-roots fallback.
	CAPEM string `json:"ca_pem"`
}

func loadCustomInstance(homeDir string) (*customInstance, error) {
	raw, err := os.ReadFile(filepath.Join(homeDir, customInstanceFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var ci customInstance
	if err := json.Unmarshal(raw, &ci); err != nil {
		return nil, fmt.Errorf("%s: %w", customInstanceFile, err)
	}
	if err := ci.validate(); err != nil {
		return nil, fmt.Errorf("%s: %w", customInstanceFile, err)
	}
	return &ci, nil
}

func (ci *customInstance) validate() error {
	u, err := url.Parse(ci.API)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return fmt.Errorf("api %q is not an http(s) URL", ci.API)
	}
	p, err := url.Parse(ci.Push)
	if err != nil || (p.Scheme != "fmprpc+tls" && p.Scheme != "fmprpc") || p.Host == "" {
		return fmt.Errorf("push %q is not an fmprpc[+tls]:// URI", ci.Push)
	}
	for _, hp := range []string{ci.BServer, ci.MDServer} {
		if _, _, err := net.SplitHostPort(hp); err != nil {
			return fmt.Errorf("kbfs server %q is not host:port", hp)
		}
	}
	if len(ci.MerkleKIDs) == 0 {
		return errors.New("merkle_kids is empty")
	}
	for _, k := range ci.MerkleKIDs {
		if _, err := keybase1.KIDFromStringChecked(k); err != nil {
			return fmt.Errorf("merkle kid %q: %w", k, err)
		}
	}
	block, _ := pem.Decode([]byte(ci.CAPEM))
	if block == nil {
		return errors.New("ca_pem holds no PEM certificate")
	}
	if _, err := x509.ParseCertificate(block.Bytes); err != nil {
		return fmt.Errorf("ca_pem: %w", err)
	}
	return nil
}

// id names this instance: a hash of its API host.
func (ci *customInstance) id() string {
	u, _ := url.Parse(ci.API)
	sum := sha256.Sum256([]byte(strings.ToLower(u.Host)))
	return hex.EncodeToString(sum[:8])
}

// homeDir is where this instance's data lives: its own directory per API
// host, so accounts, keys, caches and logs of different servers never mix
// with each other or with keybase.io's. Stored secrets are kept apart by
// service name instead (applyEnv).
func (ci *customInstance) homeDir(base string) string {
	return filepath.Join(base, "instances", ci.id())
}

// setAside renames an unusable config so the next start runs keybase.io and
// the app, which reads the same file, shows keybase.io too.
func setAside(homeDir string) {
	p := filepath.Join(homeDir, customInstanceFile)
	_ = os.Rename(p, p+".invalid")
}

// applyEnv points libkb at the instance. Must run before Configure.
//
// The run mode is devel, never prod: in prod the client enforces hardcoded
// keybase.io merkle checkpoints that no other server can satisfy.
func (ci *customInstance) applyEnv() {
	_ = os.Setenv("KEYBASE_SERVER_URI", strings.TrimRight(ci.API, "/"))
	_ = os.Setenv("KEYBASE_PUSH_SERVER_URI", ci.Push)
	_ = os.Setenv("KEYBASE_MERKLE_KIDS", strings.Join(ci.MerkleKIDs, ":"))
	// KBFS (bserver/mdserver) root certificate.
	_ = os.Setenv(kbfscrypto.EnvTestRootCertPEM, ci.CAPEM)
	// The Android Keystore keys secrets by service name and username.
	_ = os.Setenv("KEYBASE_STORED_SECRET_SERVICE", "keybase-custom-"+ci.id())
	// Devel's site is http://localhost:3000; links and proof icons should
	// go to the server instead.
	libkb.SiteURILookup[libkb.DevelRunMode] = strings.TrimRight(ci.API, "/")
}

// writeBundledCAs pins the instance CA for the API and gregor hosts in the
// config file, which is where libkb looks for a non-system root (gregor
// refuses TLS without one). Must run after Configure.
func (ci *customInstance) writeBundledCAs(g *libkb.GlobalContext) error {
	cas := jsonw.NewDictionary()
	for _, raw := range []string{ci.API, ci.Push} {
		u, err := url.Parse(raw)
		if err != nil {
			return err
		}
		if err := cas.SetKey(u.Hostname(), jsonw.NewString(ci.CAPEM)); err != nil {
			return err
		}
	}
	return g.Env.GetConfigWriter().SetWrapperAtPath("bundled_ca", cas)
}

func (ci *customInstance) applyKBFS(p *libkbfs.InitParams) {
	p.BServerAddr = ci.BServer
	p.MDServerAddr = ci.MDServer
}
