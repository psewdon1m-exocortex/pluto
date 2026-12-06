package telegram

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"net/netip"
	"time"
)

// PrivateEndpoint accepts a literal address on an internal or VPN interface.
func PrivateEndpoint(value string) (string, error) {
	place, err := netip.ParseAddrPort(value)
	if err != nil || place.Port() == 0 || place.Addr().Zone() != "" {
		return "", errors.New("expected a private IP address and port")
	}
	ip := place.Addr().Unmap()
	if !ip.IsPrivate() && !ip.IsLoopback() && !netip.MustParsePrefix("100.64.0.0/10").Contains(ip) {
		return "", errors.New("the executor endpoint must use a private or VPN address")
	}
	return netip.AddrPortFrom(ip, place.Port()).String(), nil
}

func NewRemoteExecutor(address string, certificate tls.Certificate, roots *x509.CertPool) (*LocalExecutor, error) {
	endpoint, err := PrivateEndpoint(address)
	if err != nil {
		return nil, err
	}
	transport := &http.Transport{
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{certificate}, RootCAs: roots},
		TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: 31 * time.Minute,
		IdleConnTimeout: 30 * time.Second, MaxIdleConnsPerHost: 2,
	}
	client := &http.Client{
		Timeout: 31 * time.Minute, Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return &LocalExecutor{http: client, base: "https://" + endpoint}, nil
}

func RemoteHelperTLS(certificate tls.Certificate, roots *x509.CertPool, clientName string) (*tls.Config, error) {
	if !identifier.MatchString(clientName) || clientName == "" || roots == nil {
		return nil, errors.New("the remote executor requires a trusted client CA and an exact DNS identity")
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{certificate},
		ClientCAs: roots, ClientAuth: tls.RequireAndVerifyClientCert,
		VerifyConnection: func(state tls.ConnectionState) error {
			// Match an exact SAN. Wildcards and certificates from sibling backends
			// signed by the same CA do not authorize jobs on this executor.
			for _, name := range state.PeerCertificates[0].DNSNames {
				if name == clientName {
					return nil
				}
			}
			return errors.New("client certificate does not match the configured backend identity")
		},
	}, nil
}
