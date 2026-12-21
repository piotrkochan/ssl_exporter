package prober

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/piotrkochan/ssl_exporter/v2/config"
	"github.com/piotrkochan/ssl_exporter/v2/test"
	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	"golang.org/x/crypto/ocsp"
)

type samples map[string][]*dto.Metric

func gatherSamples(t testing.TB, reg *prometheus.Registry) samples {
	t.Helper()
	families, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	out := samples{}
	for _, f := range families {
		out[f.GetName()] = f.Metric
	}
	return out
}
func (s samples) check(t *testing.T, name string, want float64, labels ...string) {
	t.Helper()
	for _, m := range s[name] {
		values := map[string]string{}
		for _, l := range m.Label {
			values[l.GetName()] = l.GetValue()
		}
		match := true
		for i := 0; i < len(labels); i += 2 {
			if value, ok := values[labels[i]]; !ok || value != labels[i+1] {
				match = false
				break
			}
		}
		if match && m.GetGauge().GetValue() == want {
			return
		}
	}
	t.Fatalf("want %s %v = %v, got %v", name, labels, want, s[name])
}

func TestInventoryIdentity(t *testing.T) {
	expired := time.Now().Add(-time.Hour)
	a, _ := test.GenerateTestCertificate(expired)
	b, _ := test.GenerateTestCertificate(time.Now().Add(time.Hour))
	data := append(append(a, a...), b...)
	certs, err := decodeCertificates(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(certs) != 3 || len(uniq(certs)) != 1 {
		t.Fatal("expected repeated DER and distinct certificates with matching issuer CN and serial")
	}
	fp := fmt.Sprintf("%x", sha256.Sum256(certs[0].Raw))
	var secrets []kubernetesSecret
	for _, name := range []string{"a", "b"} {
		secrets = append(secrets, kubernetesSecret{Metadata: kubernetesObjectMeta{Name: name, Namespace: "prod", Labels: map[string]string{"app": "api"}}, Data: map[string][]byte{"tls.crt": data}})
	}
	for _, format := range []string{"", "v2", "both", "v3"} {
		t.Run(format, func(t *testing.T) {
			reg := prometheus.NewPedanticRegistry()
			err := collectKubernetesSecretMetrics(secrets, config.SecretLabels{"app": "service"}, reg, config.Metrics{Format: format})
			if err != nil {
				t.Fatal(err)
			}
			s := gatherSamples(t, reg)
			legacy := 2
			if format == "v3" {
				legacy = 0
			}
			if len(s["ssl_kubernetes_cert_not_after"]) != legacy {
				t.Fatalf("expected %d legacy expiry samples", legacy)
			}
			if format == "" || format == "v2" {
				if len(s) != 2 {
					t.Fatal("unexpected extra families")
				}
				return
			}
			s.check(t, "ssl_certificates", 4)
			s.check(t, "ssl_certificates_expired", 2)
			s.check(t, "ssl_certificate_earliest_expiry_timestamp_seconds", float64(expired.Unix()))
			for _, name := range []string{"a", "b"} {
				labels := []string{"source", "kubernetes", "namespace", "prod", "secret", name, "key", "tls.crt", "service", "api", "fingerprint_sha256", fp}
				s.check(t, "ssl_certificate_info", 1, labels...)
				s.check(t, "ssl_certificate_not_after_timestamp_seconds", float64(expired.Unix()), labels...)
			}
			if len(s["ssl_certificate_not_before_timestamp_seconds"]) != 4 || len(s["ssl_certificate_san_info"]) != 0 {
				t.Fatal("unexpected dates or SANs")
			}
		})
	}
}

func TestInventoryOptionalDetails(t *testing.T) {
	data, _ := test.GenerateTestCertificate(time.Now())
	certs, err := decodeCertificates(data)
	if err != nil {
		t.Fatal(err)
	}
	c := certs[0]
	c.DNSNames = []string{"example.org", "example.org"}
	c.IPAddresses = []net.IP{net.ParseIP("192.0.2.1")}
	c.EmailAddresses = []string{"a@example.org"}
	c.Subject.OrganizationalUnit = []string{"Ops"}
	off := false
	opts := config.Metrics{Format: "v3", CertificateInfo: &off, CertificateSAN: true, CertificateEmails: true, CertificateOrganizationalUnits: true}
	reg := prometheus.NewPedanticRegistry()
	if err := collectCertificateMetrics(certs, reg, opts, "http_file"); err != nil {
		t.Fatal(err)
	}
	s := gatherSamples(t, reg)
	if len(s["ssl_certificate_info"]) != 0 || len(s["ssl_certificate_san_info"]) != 3 {
		t.Fatal("wrong number of info or SAN samples")
	}
	for kind, value := range map[string]string{"dns": "example.org", "ip": "192.0.2.1", "email": "a@example.org"} {
		s.check(t, "ssl_certificate_san_info", 1, "type", kind, "value", value, "source", "http_file")
	}
	s.check(t, "ssl_certificate_organizational_unit_info", 1, "value", "Ops")
}

func TestInventoryEmptyAndPartial(t *testing.T) {
	opts := config.Metrics{Format: "v3"}
	reg := prometheus.NewRegistry()
	if collectKubernetesSecretMetrics(nil, nil, reg, opts) == nil {
		t.Fatal("empty result should fail the probe")
	}
	s := gatherSamples(t, reg)
	s.check(t, "ssl_certificates", 0)
	s.check(t, "ssl_certificates_expired", 0)
	if len(s) != 2 {
		t.Fatal("unexpected expiry on empty scan")
	}
	data, _ := test.GenerateTestCertificate(time.Now())
	file := filepath.Join(t.TempDir(), "cert.pem")
	if err := os.WriteFile(file, data, 0600); err != nil {
		t.Fatal(err)
	}
	reg = prometheus.NewRegistry()
	if err := collectFileMetrics(slog.Default(), []string{file, file + ".missing"}, reg, opts); err != nil {
		t.Fatal(err)
	}
	s = gatherSamples(t, reg)
	s.check(t, "ssl_certificate_info", 1, "file", file)
	if len(s["ssl_certificates"]) != 0 {
		t.Fatal("partial inventory reported a count")
	}
	reg = prometheus.NewRegistry()
	k := KubeConfig{Path: "cfg", Clusters: []KubeConfigCluster{{Name: "cluster1", Cluster: KubeConfigClusterCert{CertificateAuthorityData: base64.StdEncoding.EncodeToString(data)}}}}
	if err := collectKubeconfigMetrics(slog.Default(), k, reg, opts); err != nil {
		t.Fatal(err)
	}
	gatherSamples(t, reg).check(t, "ssl_certificate_info", 1, "name", "cluster1", "type", "cluster", "kubeconfig", "cfg")
}

func TestV3ChainsAndOCSP(t *testing.T) {
	state, _, _ := testOCSPResponderState(t, ocsp.Good)
	leaf := state.PeerCertificates[0]
	state.VerifiedChains = [][]*x509.Certificate{{leaf}, state.PeerCertificates}
	state.OCSPResponse = nil
	reg := prometheus.NewPedanticRegistry()
	opts := config.Metrics{Format: "v3"}
	if err := collectConnectionStateMetrics(state, reg, config.OCSPSourceTLS, opts, "tcp"); err != nil {
		t.Fatal(err)
	}
	s := gatherSamples(t, reg)
	s.check(t, "ssl_chain_verified", 1)
	s.check(t, "ssl_certificates", float64(len(state.PeerCertificates)))
	s.check(t, "ssl_chain_certificate_not_after_timestamp_seconds", float64(leaf.NotAfter.Unix()), "position", "0", "chain_index", "0")
	s.check(t, "ssl_certificate_info", 1, "role", "leaf")
	s.check(t, "ssl_ocsp_stapled", 0)
	if len(s["ssl_ocsp_status"]) != 0 || len(s["ssl_verified_cert_not_after"]) != 0 {
		t.Fatal("unexpected OCSP or legacy samples")
	}
	reg = prometheus.NewPedanticRegistry()
	emitOCSP(reg, "stapled", &ocsp.Response{Status: ocsp.Good})
	emitOCSP(reg, "responder", &ocsp.Response{Status: ocsp.Revoked, RevokedAt: time.Unix(42, 0)})
	s = gatherSamples(t, reg)
	s.check(t, "ssl_ocsp_status", 1, "source", "responder", "status", "revoked")
	s.check(t, "ssl_ocsp_status", 0, "source", "responder", "status", "good")
	s.check(t, "ssl_ocsp_status", 1, "source", "stapled", "status", "good")
	s.check(t, "ssl_ocsp_revoked_at_timestamp_seconds", 42, "source", "responder")
	if len(s["ssl_ocsp_status"]) != 6 || len(s) != 2 {
		t.Fatal("unexpected OCSP states or timestamps")
	}
}

func TestV3CipherSupport(t *testing.T) {
	reg := prometheus.NewRegistry()
	results := map[uint16]bool{tls.TLS_AES_128_GCM_SHA256: true}
	if err := emitTLSCipherMetrics(nil, true, results, nil, nil, reg, config.Metrics{Format: "both"}); err != nil {
		t.Fatal(err)
	}
	s := gatherSamples(t, reg)
	s.check(t, "ssl_tls_cipher_suite_testable", 0, "cipher_suite", "TLS_AES_256_GCM_SHA384")
	s.check(t, "ssl_cipher_suite_supported", 2, "cipher_suite", "TLS_AES_256_GCM_SHA384")
	s.check(t, "ssl_tls_cipher_suite_supported", 1, "cipher_suite", "TLS_AES_128_GCM_SHA256")
	if len(s["ssl_tls_cipher_suite_supported"]) != 1 {
		t.Fatal("untested suites reported as unsupported")
	}
}

func TestV3KeystoreAndResponder(t *testing.T) {
	opts := config.Metrics{Format: "both"}
	_, file, err := createTestJKSFile(t.TempDir(), "store")
	if err != nil {
		t.Fatal(err)
	}
	reg := prometheus.NewPedanticRegistry()
	if err := collectKeystoreMetrics(slog.Default(), []string{file}, reg, "changeit", opts); err != nil {
		t.Fatal(err)
	}
	s := gatherSamples(t, reg)
	s.check(t, "ssl_certificate_info", 1, "source", "keystore", "file", file)
	s.check(t, "ssl_certificates", 1)
	if len(s["ssl_keystore_cert_not_after"]) != 1 {
		t.Fatal("missing v2 expiry")
	}

	state, response, url := testOCSPResponderState(t, ocsp.Revoked)
	reg = prometheus.NewPedanticRegistry()
	if err := collectOCSPMetrics(response, reg, opts); err != nil {
		t.Fatal(err)
	}
	collectOCSPResponderMetrics(t.Context(), state, config.OCSPProbe{ResponderURL: config.URL{URL: url}}, reg, opts)
	s = gatherSamples(t, reg)
	for _, source := range []string{"stapled", "responder"} {
		s.check(t, "ssl_ocsp_status", 1, "status", "revoked", "source", source)
	}
	s.check(t, "ssl_ocsp_response_status", 1)
	s.check(t, "ssl_ocsp_responder_status", 1)
	s.check(t, "ssl_ocsp_responder_success", 1)
}

func TestV3MalformedStaple(t *testing.T) {
	reg := prometheus.NewRegistry()
	if err := collectOCSPMetrics([]byte("bad response"), reg, config.Metrics{Format: "v3"}); err == nil {
		t.Fatal("expected parse error")
	}
	s := gatherSamples(t, reg)
	s.check(t, "ssl_ocsp_stapled", 1)
	if len(s) != 1 {
		t.Fatal("malformed response produced status or timestamp samples")
	}
}

func TestCipherProbeIncomplete(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	results, groups, err := runTLSCipherProbe(ctx, "localhost", "443", "localhost", buildCipherList(""), true, pqcKeyExchangeGroups)
	if !errors.Is(err, context.Canceled) || results != nil || groups != nil {
		t.Fatalf("expected cancellation without results, got %v, %v, %v", results, groups, err)
	}
	if _, known := handshakeResult(context.DeadlineExceeded); known {
		t.Fatal("timeout counted as a rejected cipher")
	}
}
