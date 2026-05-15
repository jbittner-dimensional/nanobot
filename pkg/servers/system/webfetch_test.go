package system

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// generateMTLSTestCerts returns a self-signed CA plus server and client leaf
// certs signed by it. The server cert is valid for 127.0.0.1 so it works with
// httptest.NewUnstartedServer. PEM bytes are returned for the leaves; the CA
// itself is returned as *x509.Certificate so callers can build cert pools.
func generateMTLSTestCerts(t *testing.T) (ca *x509.Certificate, serverCertPEM, serverKeyPEM, clientCertPEM, clientKeyPEM []byte) {
	t.Helper()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ca key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "webfetch-test-ca"},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create ca cert: %v", err)
	}
	ca, err = x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse ca cert: %v", err)
	}

	serverCertPEM, serverKeyPEM = signLeaf(t, ca, caKey, &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})

	clientCertPEM, clientKeyPEM = signLeaf(t, ca, caKey, &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: "webfetch-test-client"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})

	return ca, serverCertPEM, serverKeyPEM, clientCertPEM, clientKeyPEM
}

func signLeaf(t *testing.T, parent *x509.Certificate, parentKey *ecdsa.PrivateKey, tmpl *x509.Certificate) (certPEM, keyPEM []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate leaf key: %v", err)
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, parentKey)
	if err != nil {
		t.Fatalf("create leaf cert: %v", err)
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal leaf key: %v", err)
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM
}

func newMTLSTestServer(t *testing.T, ca *x509.Certificate, serverCertPEM, serverKeyPEM []byte, body string) *httptest.Server {
	t.Helper()
	serverCert, err := tls.X509KeyPair(serverCertPEM, serverKeyPEM)
	if err != nil {
		t.Fatalf("load server keypair: %v", err)
	}
	clientCAs := x509.NewCertPool()
	clientCAs.AddCert(ca)

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte(body))
	}))
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{serverCert},
		ClientCAs:    clientCAs,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

// trustServerCA wires the test CA into the Server's webFetch transport so the
// outbound TLS handshake can verify the test server's cert. Mirrors what the
// SSL_CERT_FILE env var does in production (handled separately by the
// MCPCACert mount).
func trustServerCA(t *testing.T, s *Server, ca *x509.Certificate) {
	t.Helper()
	rootCAs := x509.NewCertPool()
	rootCAs.AddCert(ca)
	if s.webFetchTransport.TLSClientConfig == nil {
		s.webFetchTransport.TLSClientConfig = &tls.Config{}
	}
	s.webFetchTransport.TLSClientConfig.RootCAs = rootCAs
}

func TestWebFetchPresentsClientCertWhenEnvVarsSet(t *testing.T) {
	ca, serverCertPEM, serverKeyPEM, clientCertPEM, clientKeyPEM := generateMTLSTestCerts(t)

	dir := t.TempDir()
	certPath := filepath.Join(dir, "client.crt")
	keyPath := filepath.Join(dir, "client.key")
	if err := os.WriteFile(certPath, clientCertPEM, 0o600); err != nil {
		t.Fatalf("write client cert: %v", err)
	}
	if err := os.WriteFile(keyPath, clientKeyPEM, 0o600); err != nil {
		t.Fatalf("write client key: %v", err)
	}

	srv := newMTLSTestServer(t, ca, serverCertPEM, serverKeyPEM, "hello mtls")

	// NewServer reads env vars at init time, so set them first.
	t.Setenv("OBOT_CLIENT_CERT", certPath)
	t.Setenv("OBOT_CLIENT_KEY", keyPath)

	s := NewServer("", t.TempDir())
	trustServerCA(t, s, ca)

	out, err := s.webFetch(context.Background(), WebFetchParams{URL: srv.URL, Format: "text"})
	if err != nil {
		t.Fatalf("webFetch with valid client cert failed: %v", err)
	}
	if !strings.Contains(out, "hello mtls") {
		t.Fatalf("unexpected body: %q", out)
	}
}

func TestWebFetchWithoutClientCertFailsMTLSHandshake(t *testing.T) {
	ca, serverCertPEM, serverKeyPEM, _, _ := generateMTLSTestCerts(t)

	srv := newMTLSTestServer(t, ca, serverCertPEM, serverKeyPEM, "should not reach")

	// Explicitly clear env vars in case the harness has them set.
	t.Setenv("OBOT_CLIENT_CERT", "")
	t.Setenv("OBOT_CLIENT_KEY", "")

	s := NewServer("", t.TempDir())
	trustServerCA(t, s, ca)

	_, err := s.webFetch(context.Background(), WebFetchParams{URL: srv.URL, Format: "text"})
	if err == nil {
		t.Fatal("expected webFetch to fail without client cert, but it succeeded")
	}
	// This is the same handshake failure reported in production. Go's TLS
	// error string is stable: "tls: certificate required".
	if !strings.Contains(err.Error(), "tls:") {
		t.Fatalf("expected a TLS handshake error, got: %v", err)
	}
}

func TestNewWebFetchTransportFallsBackOnBadCertPaths(t *testing.T) {
	t.Setenv("OBOT_CLIENT_CERT", "/this/path/does/not/exist/cert.pem")
	t.Setenv("OBOT_CLIENT_KEY", "/this/path/does/not/exist/key.pem")

	transport := newWebFetchTransport()
	if transport == nil {
		t.Fatal("transport should not be nil when env vars point at missing files")
	}
	if transport.TLSClientConfig != nil && len(transport.TLSClientConfig.Certificates) > 0 {
		t.Fatal("no client cert should have been loaded from invalid paths")
	}
}
