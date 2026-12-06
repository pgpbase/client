package keybase

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func testCAPEM(t *testing.T) string {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func validInstance(t *testing.T) customInstance {
	return customInstance{
		API:        "http://kb.example.com:3000",
		Push:       "fmprpc+tls://kb.example.com:9911",
		BServer:    "kb.example.com:7443",
		MDServer:   "kb.example.com:7444",
		MerkleKIDs: []string{"012026d48f3c21661722df186218875782b79f83951814f68866f514d4d6fb42aaba0a"},
		CAPEM:      testCAPEM(t),
	}
}

func TestLoadCustomInstance(t *testing.T) {
	dir := t.TempDir()
	ci, err := loadCustomInstance(dir)
	require.NoError(t, err)
	require.Nil(t, ci, "no file means keybase.io")

	want := validInstance(t)
	raw, err := json.Marshal(want)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dir, customInstanceFile), raw, 0o600))
	ci, err = loadCustomInstance(dir)
	require.NoError(t, err)
	require.Equal(t, want, *ci)

	require.NoError(t, os.WriteFile(filepath.Join(dir, customInstanceFile), []byte("{"), 0o600))
	_, err = loadCustomInstance(dir)
	require.Error(t, err)
}

func TestCustomInstanceValidate(t *testing.T) {
	for name, mutate := range map[string]func(*customInstance){
		"api scheme":  func(c *customInstance) { c.API = "ftp://x" },
		"push scheme": func(c *customInstance) { c.Push = "https://x:1" },
		"bserver":     func(c *customInstance) { c.BServer = "no-port" },
		"no kids":     func(c *customInstance) { c.MerkleKIDs = nil },
		"bad kid":     func(c *customInstance) { c.MerkleKIDs = []string{"zz"} },
		"no ca":       func(c *customInstance) { c.CAPEM = "" },
	} {
		ci := validInstance(t)
		mutate(&ci)
		require.Error(t, ci.validate(), name)
	}
	ci := validInstance(t)
	require.NoError(t, ci.validate())
}

func TestCustomInstanceHomeDirPerHost(t *testing.T) {
	a := validInstance(t)
	b := validInstance(t)
	b.API = "https://other.example.com"
	require.NotEqual(t, a.homeDir("/h"), b.homeDir("/h"))
	require.Equal(t, "/h", filepath.Dir(filepath.Dir(a.homeDir("/h"))))
}
