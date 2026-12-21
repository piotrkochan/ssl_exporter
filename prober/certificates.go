package prober

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"slices"
	"time"

	"github.com/piotrkochan/ssl_exporter/v2/config"
	"github.com/prometheus/client_golang/prometheus"
)

type validityMetrics struct {
	after, before *prometheus.GaugeVec
}

func (v validityMetrics) set(c *x509.Certificate, labels []string) {
	if !c.NotAfter.IsZero() {
		v.after.WithLabelValues(labels...).Set(float64(c.NotAfter.Unix()))
	}
	if !c.NotBefore.IsZero() {
		v.before.WithLabelValues(labels...).Set(float64(c.NotBefore.Unix()))
	}
}

func gaugeVec(name, help string, labels []string) *prometheus.GaugeVec {
	return prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "ssl_" + name, Help: help}, labels)
}

func validity(prefix string, labels []string) validityMetrics {
	return validityMetrics{
		after:  gaugeVec(prefix+"_not_after_timestamp_seconds", "Certificate expiry as a Unix timestamp in seconds.", labels),
		before: gaugeVec(prefix+"_not_before_timestamp_seconds", "Start of certificate validity as a Unix timestamp in seconds.", labels),
	}
}

// Each probe owns one inventory. Verified paths are counted separately.
type inventory struct {
	registry       *prometheus.Registry
	source         string
	opts           config.Metrics
	legacy, dates  validityMetrics
	info, san, ou  *prometheus.GaugeVec
	now, earliest  time.Time
	count, expired int
}

func newInventory(reg *prometheus.Registry, opts config.Metrics, source string, location, extra []string) (*inventory, error) {
	inv := &inventory{registry: reg, source: source, opts: opts, now: time.Now()}
	var collectors []prometheus.Collector
	if opts.V2() {
		prefix, desc := "", ""
		switch source {
		case "file":
			prefix, desc = "file_", " for a certificate found in a file"
		case "keystore":
			prefix, desc = "keystore_", " for a certificate found in a Java KeyStore (JKS) or PKCS12 file"
		case "kubernetes":
			prefix, desc = "kubernetes_", " for a certificate found in a kubernetes secret"
		case "kubeconfig":
			prefix, desc = "kubeconfig_", " for a certificate found in a kubeconfig"
		}
		labels := append([]string{}, location...)
		labels = append(labels, config.LegacyCertificateLabels()...)
		labels = append(labels, extra...)
		inv.legacy = validityMetrics{
			after:  gaugeVec(prefix+"cert_not_after", "NotAfter expressed as a Unix Epoch Time"+desc, labels),
			before: gaugeVec(prefix+"cert_not_before", "NotBefore expressed as a Unix Epoch Time"+desc, labels),
		}
		collectors = append(collectors, inv.legacy.after, inv.legacy.before)
	}
	if opts.V3() {
		labels := append([]string{"source", "role", "fingerprint_sha256"}, location...)
		labels = append(labels, extra...)
		labels = slices.Clip(labels)
		inv.dates = validity("certificate", labels)
		collectors = append(collectors, inv.dates.after, inv.dates.before)
		if opts.InfoEnabled() {
			inv.info = gaugeVec("certificate_info", "Certificate subject, issuer and algorithms.", append(labels, config.CertificateInfoLabels()...))
			collectors = append(collectors, inv.info)
		}
		if opts.CertificateSAN || opts.CertificateEmails {
			inv.san = gaugeVec("certificate_san_info", "Subject alternative name on the certificate.", append(labels, "type", "value"))
			collectors = append(collectors, inv.san)
		}
		if opts.CertificateOrganizationalUnits {
			inv.ou = gaugeVec("certificate_organizational_unit_info", "Organizational unit in the certificate subject.", append(labels, "value"))
			collectors = append(collectors, inv.ou)
		}
	}
	for _, c := range collectors {
		if err := reg.Register(c); err != nil {
			return nil, err
		}
	}
	return inv, nil
}

// add receives all certificates at one location, including repeated PEM blocks.
func (inv *inventory) add(certs []*x509.Certificate, location, extra []string) {
	if inv.opts.V2() {
		for _, c := range uniq(certs) {
			labels := append(location, labelValues(c)...)
			inv.legacy.set(c, append(labels, extra...))
			if !inv.opts.V3() {
				inv.count++
			}
		}
	}
	if !inv.opts.V3() {
		return
	}
	seen := make(map[[sha256.Size]byte]bool)
	for i, c := range certs {
		digest := sha256.Sum256(c.Raw)
		if seen[digest] {
			continue
		}
		seen[digest] = true
		inv.count++
		if !c.NotAfter.IsZero() {
			if inv.earliest.IsZero() || c.NotAfter.Before(inv.earliest) {
				inv.earliest = c.NotAfter
			}
			if c.NotAfter.Before(inv.now) {
				inv.expired++
			}
		}
		role := "unknown"
		if i == 0 && (inv.source == "tcp" || inv.source == "https") {
			role = "leaf"
		} else if c.IsCA {
			role = "ca"
		}
		labels := append([]string{inv.source, role, hex.EncodeToString(digest[:])}, location...)
		labels = append(labels, extra...)
		inv.dates.set(c, labels)
		if inv.info != nil {
			inv.info.WithLabelValues(append(labels, c.Subject.CommonName, c.Issuer.CommonName, c.SerialNumber.String(), c.PublicKeyAlgorithm.String(), c.SignatureAlgorithm.String())...).Set(1)
		}
		if inv.opts.CertificateSAN {
			for _, dns := range c.DNSNames {
				inv.san.WithLabelValues(append(labels, "dns", dns)...).Set(1)
			}
			for _, ip := range c.IPAddresses {
				inv.san.WithLabelValues(append(labels, "ip", ip.String())...).Set(1)
			}
		}
		if inv.opts.CertificateEmails {
			for _, email := range c.EmailAddresses {
				inv.san.WithLabelValues(append(labels, "email", email)...).Set(1)
			}
		}
		if inv.ou != nil {
			for _, ou := range c.Subject.OrganizationalUnit {
				inv.ou.WithLabelValues(append(labels, ou)...).Set(1)
			}
		}
	}
}

func (inv *inventory) finish(complete bool) error {
	if inv.opts.V3() && complete {
		gauge(inv.registry, "certificates", "Certificates found, counted once per location.", float64(inv.count))
		gauge(inv.registry, "certificates_expired", "Expired certificates found, counted once per location.", float64(inv.expired))
		if !inv.earliest.IsZero() {
			gauge(inv.registry, "certificate_earliest_expiry_timestamp_seconds", "Earliest certificate expiry as a Unix timestamp in seconds.", float64(inv.earliest.Unix()))
		}
	}
	if inv.count == 0 {
		if inv.source == "keystore" {
			return fmt.Errorf("keystore contains no usable entries")
		}
		return fmt.Errorf("No certificates found")
	}
	return nil
}
