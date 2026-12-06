package telegram

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"math/big"
	"net"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"
)

func TestRemoteExecutorAcceptsOnlyPairedBackend(t *testing.T) {
	now := time.Now()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	cert := func(template, authority *x509.Certificate, signer *ecdsa.PrivateKey) (tls.Certificate, *ecdsa.PrivateKey) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if signer == nil {
			signer = key
		}
		der, err := x509.CreateCertificate(rand.Reader, template, authority, &key.PublicKey, signer)
		if err != nil {
			t.Fatal(err)
		}
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, key
	}
	caTLS, caKey := cert(ca, ca, nil)
	issuer, err := x509.ParseCertificate(caTLS.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(issuer)
	leaf := func(serial int64, purpose x509.ExtKeyUsage) x509.Certificate {
		return x509.Certificate{SerialNumber: big.NewInt(serial), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{purpose}}
	}
	serverLeaf := leaf(2, x509.ExtKeyUsageServerAuth)
	serverLeaf.IPAddresses = []net.IP{net.IPv4(127, 0, 0, 1)}
	serverCert, _ := cert(&serverLeaf, issuer, caKey)
	clientLeaf := leaf(3, x509.ExtKeyUsageClientAuth)
	clientLeaf.DNSNames = []string{"backend.pluto.internal"}
	clientCert, _ := cert(&clientLeaf, issuer, caKey)
	siblingLeaf := leaf(4, x509.ExtKeyUsageClientAuth)
	siblingLeaf.DNSNames = []string{"*.pluto.internal"}
	sibling, _ := cert(&siblingLeaf, issuer, caKey)
	remoteTLS, err := RemoteHelperTLS(serverCert, roots, "backend.pluto.internal")
	if err != nil {
		t.Fatal(err)
	}
	executor := &waitingExecutor{called: make(chan struct{}), finish: make(chan struct{})}
	close(executor.finish)
	receipts, err := OpenReceipts(t.Context(), filepath.Join(t.TempDir(), "executor.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer receipts.Close()
	server := httptest.NewUnstartedServer(HelperHandler(t.Context(), executor, receipts))
	server.TLS = remoteTLS
	server.StartTLS()
	defer server.Close()
	request := Request{ID: randomID(), AttemptID: randomID(), Action: "pluto.run", Inputs: json.RawMessage(`{}`)}
	address := server.Listener.Addr().String()
	for _, wrong := range []struct {
		cert  tls.Certificate
		roots *x509.CertPool
	}{{sibling, roots}, {tls.Certificate{}, roots}, {clientCert, x509.NewCertPool()}} {
		client, err := NewRemoteExecutor(address, wrong.cert, wrong.roots)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := client.Run(t.Context(), request); err == nil {
			t.Fatal("unsupported TLS identity reached the executor")
		}
	}
	client, err := NewRemoteExecutor(address, clientCert, roots)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		result, err := client.Run(t.Context(), request)
		if err != nil || result.Summary != "durable result after socket failure" {
			t.Fatalf("paired backend did not receive a receipt: %+v %v", result, err)
		}
	}
	if executor.count.Load() != 1 {
		t.Fatal("replayed remote request reached execution twice")
	}
}

func TestPrivateExecutorEndpoints(t *testing.T) {
	for _, address := range []string{"10.31.0.10:8443", "[fd11::10]:8443", "100.70.1.1:8443", "127.0.0.1:8443"} {
		if _, err := PrivateEndpoint(address); err != nil {
			t.Errorf("private endpoint rejected: %s", address)
		}
	}
	for _, address := range []string{"8.8.8.8:8443", "0.0.0.0:8443", "[::]:8443", "[2001:db8::3]:8443", "somewhere:443", "10.31.0.10:0"} {
		if _, err := PrivateEndpoint(address); err == nil {
			t.Errorf("invalid endpoint accepted: %s", address)
		}
	}
}

func TestRemoteExecutorCannotReuseJobsFromAnotherDeployment(t *testing.T) {
	path := filepath.Join(t.TempDir(), "jobs.db")
	store, err := OpenStore(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.ExecContext(t.Context(), "UPDATE cursor SET next=42 WHERE id=1"); err != nil {
		t.Fatal(err)
	}
	if err := store.BindEndpoint(t.Context(), "remote-deployment", true); err == nil {
		t.Fatal("an unbound database with pending Telegram state was adopted by a remote deployment")
	}
	if err := store.BindEndpoint(t.Context(), "legacy-local-deployment", false); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store, err = OpenStore(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := store.BindEndpoint(t.Context(), "legacy-local-deployment", false); err != nil {
		t.Fatal(err)
	}
	if err := store.BindEndpoint(t.Context(), "remote-deployment", true); err == nil {
		t.Fatal("a bound database accepted a different executor")
	}
}
