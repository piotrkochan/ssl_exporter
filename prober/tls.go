package prober

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net"

	"github.com/piotrkochan/ssl_exporter/v2/config"
	"github.com/prometheus/client_golang/prometheus"
)

// newTLSConfig sets up TLS config and instruments it with a function that
// collects metrics for the verified chain
func newTLSConfig(target string, registry *prometheus.Registry, module config.Module, source string) (*tls.Config, error) {
	tlsConfig, err := config.NewTLSConfig(&module.TLSConfig)
	if err != nil {
		return nil, err
	}

	if tlsConfig.ServerName == "" && target != "" {
		targetAddress, _, err := net.SplitHostPort(target)
		if err != nil {
			return nil, err
		}
		tlsConfig.ServerName = targetAddress
	}

	tlsConfig.VerifyConnection = func(state tls.ConnectionState) error {
		return collectConnectionStateMetrics(state, registry, module.OCSP.SourceOrDefault(), module.Metrics, source)
	}

	return tlsConfig, nil
}

// Keep the v2 identity rule for legacy metrics, even in dual output.
func uniq(certs []*x509.Certificate) []*x509.Certificate {
	if len(certs) < 2 {
		return certs
	}
	type identity struct{ issuer, serial string }
	seen := make(map[identity]bool, len(certs))
	out := make([]*x509.Certificate, 0, len(certs))
	for _, c := range certs {
		key := identity{c.Issuer.CommonName, c.SerialNumber.String()}
		if !seen[key] {
			seen[key] = true
			out = append(out, c)
		}
	}
	return out
}

func decodeCertificates(data []byte) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	for block, rest := pem.Decode(data); block != nil; block, rest = pem.Decode(rest) {
		if block.Type == "CERTIFICATE" || block.Type == "TRUSTED CERTIFICATE" {
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return certs, err
			}
			certs = append(certs, cert)
		}
	}

	return certs, nil
}

func recordVerificationFailure(reg *prometheus.Registry, opts config.Metrics, err error) {
	var failure *tls.CertificateVerificationError
	if opts.V3() && errors.As(err, &failure) {
		gauge(reg, "chain_verified", "Whether TLS certificate verification succeeded.", 0)
	}
}
