package prober

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/piotrkochan/ssl_exporter/v2/config"
	"github.com/prometheus/client_golang/prometheus"
	"golang.org/x/crypto/ocsp"
)

const (
	namespace = "ssl"
)

func gauge(reg *prometheus.Registry, name, help string, value float64) {
	g := prometheus.NewGauge(prometheus.GaugeOpts{Name: "ssl_" + name, Help: help})
	g.Set(value)
	reg.MustRegister(g)
}

func boolValue(b bool) float64 {
	if b {
		return 1
	}
	return 0
}

func collectConnectionStateMetrics(state tls.ConnectionState, registry *prometheus.Registry, ocspSource config.OCSPSource, opts config.Metrics, source string) error {
	if err := collectTLSVersionMetrics(state.Version, registry); err != nil {
		return err
	}

	if err := collectCipherMetrics(state.CipherSuite, registry, opts); err != nil {
		return err
	}

	if err := collectKeyExchangeMetrics(state.CurveID, registry, opts); err != nil {
		return err
	}

	if err := collectCertificateMetrics(state.PeerCertificates, registry, opts, source); err != nil {
		return err
	}

	if err := collectVerifiedChainMetrics(state.VerifiedChains, registry, opts, source); err != nil {
		return err
	}

	if ocspSource.UsesTLS() {
		return collectOCSPMetrics(state.OCSPResponse, registry, opts)
	}

	return nil
}

func collectKeyExchangeMetrics(curveID tls.CurveID, registry *prometheus.Registry, opts config.Metrics) error {
	pq := "false"
	switch curveID {
	case tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024:
		pq = "true"
	}
	curveName := curveID.String()
	if curveID == 0 {
		curveName = "RSA"
	}
	emit := func(name string) {
		g := gaugeVec(name, "The key exchange mechanism used for the TLS connection", []string{"key_exchange", "post_quantum"})
		registry.MustRegister(g)
		g.WithLabelValues(curveName, pq).Set(1)
	}
	if opts.V2() {
		emit("tls_key_exchange")
	}
	if opts.V3() {
		emit("tls_key_exchange_info")
	}
	return nil
}

func collectCipherMetrics(cipherSuite uint16, registry *prometheus.Registry, opts config.Metrics) error {
	insecure := "false"
	for _, s := range tls.InsecureCipherSuites() {
		if s.ID == cipherSuite {
			insecure = "true"
			break
		}
	}
	emit := func(name string) {
		g := gaugeVec(name, "The cipher suite negotiated for the TLS connection", []string{"cipher_suite", "insecure"})
		registry.MustRegister(g)
		g.WithLabelValues(tls.CipherSuiteName(cipherSuite), insecure).Set(1)
	}
	if opts.V2() {
		emit("tls_cipher_suite")
	}
	if opts.V3() {
		emit("tls_cipher_suite_info")
	}
	return nil
}

func collectTLSVersionMetrics(version uint16, registry *prometheus.Registry) error {
	var (
		tlsVersion = prometheus.NewGaugeVec(
			prometheus.GaugeOpts{
				Name: prometheus.BuildFQName(namespace, "", "tls_version_info"),
				Help: "The TLS version used",
			},
			[]string{"version"},
		)
	)
	registry.MustRegister(tlsVersion)

	var v string
	switch version {
	case tls.VersionTLS10:
		v = "TLS 1.0"
	case tls.VersionTLS11:
		v = "TLS 1.1"
	case tls.VersionTLS12:
		v = "TLS 1.2"
	case tls.VersionTLS13:
		v = "TLS 1.3"
	default:
		v = "unknown"
	}

	tlsVersion.WithLabelValues(v).Set(1)

	return nil
}

func collectCertificateMetrics(certs []*x509.Certificate, registry *prometheus.Registry, opts config.Metrics, source string) error {
	inv, err := newInventory(registry, opts, source, nil, nil)
	if err != nil {
		return err
	}
	inv.add(certs, nil, nil)
	return inv.finish(true)
}

func earliestExpiry(chain []*x509.Certificate) time.Time {
	var first time.Time
	for _, cert := range chain {
		if !cert.NotAfter.IsZero() && (first.IsZero() || cert.NotAfter.Before(first)) {
			first = cert.NotAfter
		}
	}
	return first
}

func collectVerifiedChainMetrics(chains [][]*x509.Certificate, reg *prometheus.Registry, opts config.Metrics, source string) error {
	if len(chains) == 0 {
		return nil
	}
	sort.SliceStable(chains, func(i, j int) bool { return earliestExpiry(chains[i]).After(earliestExpiry(chains[j])) })
	if opts.V2() {
		labels := append([]string{"chain_no"}, config.LegacyCertificateLabels()...)
		dates := validityMetrics{
			after:  gaugeVec("verified_cert_not_after", "NotAfter expressed as a Unix Epoch Time", labels),
			before: gaugeVec("verified_cert_not_before", "NotBefore expressed as a Unix Epoch Time", labels),
		}
		reg.MustRegister(dates.after, dates.before)
		for i, chain := range chains {
			for _, c := range uniq(chain) {
				dates.set(c, append([]string{strconv.Itoa(i)}, labelValues(c)...))
			}
		}
	}
	if opts.V3() {
		gauge(reg, "chain_verified", "Whether TLS certificate verification succeeded.", 1)
		dates := validity("chain_certificate", []string{"source", "chain_index", "position", "fingerprint_sha256"})
		length := gaugeVec("chain_length", "Number of certificates in the verified path.", []string{"chain_index"})
		expiry := gaugeVec("chain_earliest_expiry_timestamp_seconds", "Earliest expiry in the verified path in Unix seconds.", []string{"chain_index"})
		reg.MustRegister(dates.after, dates.before, length, expiry)
		for i, chain := range chains {
			index := strconv.Itoa(i)
			length.WithLabelValues(index).Set(float64(len(chain)))
			if t := earliestExpiry(chain); !t.IsZero() {
				expiry.WithLabelValues(index).Set(float64(t.Unix()))
			}
			for j, c := range chain {
				dates.set(c, []string{source, index, strconv.Itoa(j), fmt.Sprintf("%x", sha256.Sum256(c.Raw))})
			}
		}
	}
	return nil
}

func collectOCSPMetrics(ocspResponse []byte, registry *prometheus.Registry, opts config.Metrics) error {
	var resp *ocsp.Response
	var err error
	if len(ocspResponse) > 0 {
		resp, err = ocsp.ParseResponse(ocspResponse, nil)
	}
	if opts.V3() {
		gauge(registry, "ocsp_stapled", "Whether the server sent a stapled OCSP response.", boolValue(len(ocspResponse) > 0))
		if err == nil && resp != nil {
			emitOCSP(registry, "stapled", resp)
		}
	}
	if !opts.V2() {
		return err
	}
	var (
		ocspStapled = prometheus.NewGauge(
			prometheus.GaugeOpts{
				Name: prometheus.BuildFQName(namespace, "", "ocsp_response_stapled"),
				Help: "If the connection state contains a stapled OCSP response",
			},
		)
		ocspStatus = prometheus.NewGauge(
			prometheus.GaugeOpts{
				Name: prometheus.BuildFQName(namespace, "", "ocsp_response_status"),
				Help: "The status in the OCSP response 0=Good 1=Revoked 2=Unknown",
			},
		)
		ocspProducedAt = prometheus.NewGauge(
			prometheus.GaugeOpts{
				Name: prometheus.BuildFQName(namespace, "", "ocsp_response_produced_at"),
				Help: "The producedAt value in the OCSP response, expressed as a Unix Epoch Time",
			},
		)
		ocspThisUpdate = prometheus.NewGauge(
			prometheus.GaugeOpts{
				Name: prometheus.BuildFQName(namespace, "", "ocsp_response_this_update"),
				Help: "The thisUpdate value in the OCSP response, expressed as a Unix Epoch Time",
			},
		)
		ocspNextUpdate = prometheus.NewGauge(
			prometheus.GaugeOpts{
				Name: prometheus.BuildFQName(namespace, "", "ocsp_response_next_update"),
				Help: "The nextUpdate value in the OCSP response, expressed as a Unix Epoch Time",
			},
		)
		ocspRevokedAt = prometheus.NewGauge(
			prometheus.GaugeOpts{
				Name: prometheus.BuildFQName(namespace, "", "ocsp_response_revoked_at"),
				Help: "The revocationTime value in the OCSP response, expressed as a Unix Epoch Time",
			},
		)
	)
	registry.MustRegister(
		ocspStapled,
		ocspStatus,
		ocspProducedAt,
		ocspThisUpdate,
		ocspNextUpdate,
		ocspRevokedAt,
	)

	if len(ocspResponse) == 0 {
		return nil
	}

	if err != nil {
		return err
	}

	ocspStapled.Set(1)
	ocspStatus.Set(float64(resp.Status))
	ocspProducedAt.Set(float64(resp.ProducedAt.Unix()))
	ocspThisUpdate.Set(float64(resp.ThisUpdate.Unix()))
	ocspNextUpdate.Set(float64(resp.NextUpdate.Unix()))
	ocspRevokedAt.Set(float64(resp.RevokedAt.Unix()))

	return nil
}

func collectFileMetrics(logger *slog.Logger, files []string, registry *prometheus.Registry, opts config.Metrics) error {
	complete := true
	inv, err := newInventory(registry, opts, "file", []string{"file"}, nil)
	if err != nil {
		return err
	}
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			complete = false
			logger.Debug(fmt.Sprintf("Error reading file %s: %s", f, err))
			continue
		}
		certs, err := decodeCertificates(data)
		if err != nil {
			return err
		}
		inv.add(certs, []string{f}, nil)
	}
	return inv.finish(complete)
}

func collectKeystoreMetrics(logger *slog.Logger, files []string, registry *prometheus.Registry, password string, opts config.Metrics) error {
	var loadErrors []error
	inv, err := newInventory(registry, opts, "keystore", []string{"file"}, nil)
	if err != nil {
		return err
	}
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			loadErrors = append(loadErrors, fmt.Errorf("reading keystore file %q: %w", f, err))
			continue
		}
		certs, err := readKeyStore(data, password)
		if err != nil {
			loadErrors = append(loadErrors, fmt.Errorf("loading keystore file %q: %w", f, err))
			continue
		}
		inv.add(certs, []string{f}, nil)
	}
	if inv.count == 0 && len(loadErrors) > 0 {
		return fmt.Errorf("loading keystore files: %w", errors.Join(loadErrors...))
	}

	for _, err := range loadErrors {
		logger.Debug("Skipping keystore file", "err", err)
	}

	return inv.finish(len(loadErrors) == 0)
}

func collectKubernetesSecretMetrics(secrets []kubernetesSecret, secretLabels config.SecretLabels, registry *prometheus.Registry, opts config.Metrics) error {
	labelKeys := make([]string, 0, len(secretLabels))
	for key := range secretLabels {
		labelKeys = append(labelKeys, key)
	}
	sort.Strings(labelKeys)
	var labelNames []string
	for _, key := range labelKeys {
		labelNames = append(labelNames, secretLabels[key])
	}
	inv, err := newInventory(registry, opts, "kubernetes", []string{"namespace", "secret", "key"}, labelNames)
	if err != nil {
		return err
	}
	for _, secret := range secrets {
		for _, key := range []string{"tls.crt", "ca.crt"} {
			data := secret.Data[key]
			if len(data) == 0 {
				continue
			}
			certs, err := decodeCertificates(data)
			if err != nil {
				return err
			}
			var extra []string
			for _, k := range labelKeys {
				extra = append(extra, secret.Metadata.Labels[k])
			}
			inv.add(certs, []string{secret.Metadata.Namespace, secret.Metadata.Name, key}, extra)
		}
	}
	return inv.finish(true)
}

func collectKubeconfigMetrics(logger *slog.Logger, kubeconfig KubeConfig, registry *prometheus.Registry, opts config.Metrics) error {
	inv, err := newInventory(registry, opts, "kubeconfig", []string{"kubeconfig", "name", "type"}, nil)
	if err != nil {
		return err
	}
	for _, c := range kubeconfig.Clusters {
		var data []byte
		var err error
		if c.Cluster.CertificateAuthorityData != "" {
			data, err = base64.StdEncoding.DecodeString(c.Cluster.CertificateAuthorityData)
			if err != nil {
				return err
			}
		} else if c.Cluster.CertificateAuthority != "" {
			data, err = os.ReadFile(c.Cluster.CertificateAuthority)
			if err != nil {
				logger.Debug(fmt.Sprintf("Error reading file %s: %s", c.Cluster.CertificateAuthority, err))
				return err
			}
		}
		if data == nil {
			continue
		}
		certs, err := decodeCertificates(data)
		if err != nil {
			return err
		}
		inv.add(certs, []string{kubeconfig.Path, c.Name, "cluster"}, nil)
	}
	for _, u := range kubeconfig.Users {
		var data []byte
		var err error
		if u.User.ClientCertificateData != "" {
			data, err = base64.StdEncoding.DecodeString(u.User.ClientCertificateData)
			if err != nil {
				return err
			}
		} else if u.User.ClientCertificate != "" {
			data, err = os.ReadFile(u.User.ClientCertificate)
			if err != nil {
				logger.Debug(fmt.Sprintf("Error reading file %s: %s", u.User.ClientCertificate, err))
				return err
			}
		}
		if data == nil {
			continue
		}
		certs, err := decodeCertificates(data)
		if err != nil {
			return err
		}
		inv.add(certs, []string{kubeconfig.Path, u.Name, "user"}, nil)
	}
	return inv.finish(true)
}

func labelValues(cert *x509.Certificate) []string {
	return []string{
		cert.SerialNumber.String(),
		cert.Issuer.CommonName,
		cert.Subject.CommonName,
		dnsNames(cert),
		ipAddresses(cert),
		emailAddresses(cert),
		organizationalUnits(cert),
	}
}

func dnsNames(cert *x509.Certificate) string {
	if len(cert.DNSNames) > 0 {
		return "," + strings.Join(cert.DNSNames, ",") + ","
	}

	return ""
}

func emailAddresses(cert *x509.Certificate) string {
	if len(cert.EmailAddresses) > 0 {
		return "," + strings.Join(cert.EmailAddresses, ",") + ","
	}

	return ""
}

func ipAddresses(cert *x509.Certificate) string {
	if len(cert.IPAddresses) > 0 {
		ips := ","
		for _, ip := range cert.IPAddresses {
			ips = ips + ip.String() + ","
		}
		return ips
	}

	return ""
}

func organizationalUnits(cert *x509.Certificate) string {
	if len(cert.Subject.OrganizationalUnit) > 0 {
		return "," + strings.Join(cert.Subject.OrganizationalUnit, ",") + ","
	}

	return ""
}
