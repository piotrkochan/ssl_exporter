package config

import (
	"fmt"
	"slices"
)

// Metrics selects the families returned by a module's /probe endpoint.
type Metrics struct {
	Format                         string `yaml:"format,omitempty"`
	CertificateInfo                *bool  `yaml:"certificate_info,omitempty"`
	CertificateSAN                 bool   `yaml:"certificate_san,omitempty"`
	CertificateEmails              bool   `yaml:"certificate_emails,omitempty"`
	CertificateOrganizationalUnits bool   `yaml:"certificate_organizational_units,omitempty"`
}

func (m Metrics) V2() bool          { return m.Format != "v3" }
func (m Metrics) V3() bool          { return m.Format == "v3" || m.Format == "both" }
func (m Metrics) InfoEnabled() bool { return m.CertificateInfo == nil || *m.CertificateInfo }

func LegacyCertificateLabels() []string {
	return []string{"serial_no", "issuer_cn", "cn", "dnsnames", "ips", "emails", "ou"}
}

func CertificateInfoLabels() []string {
	return []string{"subject_cn", "issuer_cn", "serial_number", "public_key_algorithm", "signature_algorithm"}
}

func (m Metrics) validate(labels SecretLabels) error {
	if !m.V3() {
		if m.Format != "" && m.Format != "v2" {
			return fmt.Errorf("metrics.format must be v2, v3 or both, got %q", m.Format)
		}
		if m.CertificateInfo != nil || m.CertificateSAN || m.CertificateEmails || m.CertificateOrganizationalUnits {
			return fmt.Errorf("certificate metric options require metrics.format v3 or both")
		}
		return nil
	}
	reserved := []string{"source", "role", "fingerprint_sha256"}
	if m.InfoEnabled() {
		reserved = append(reserved, CertificateInfoLabels()...)
	}
	if m.CertificateSAN || m.CertificateEmails {
		reserved = append(reserved, "type", "value")
	}
	if m.CertificateOrganizationalUnits {
		reserved = append(reserved, "value")
	}
	for _, name := range labels {
		if slices.Contains(reserved, name) {
			return fmt.Errorf("secret_labels: %q is reserved by v3 metrics", name)
		}
	}
	return nil
}
