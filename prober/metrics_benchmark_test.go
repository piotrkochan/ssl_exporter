package prober

import (
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"log/slog"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/piotrkochan/ssl_exporter/v2/config"
	"github.com/piotrkochan/ssl_exporter/v2/test"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/common/expfmt"
)

// Compare a shared certificate in many Secrets with distinct certificates in one file.
// Only collection and text encoding run inside the timed section.
func BenchmarkInventory(b *testing.B) {
	data, _ := test.GenerateTestCertificate(time.Now().Add(time.Hour))
	off := false
	for _, size := range []int{100, 1000, 10000} {
		secrets := make([]kubernetesSecret, size)
		for i := range secrets {
			secrets[i] = kubernetesSecret{Metadata: kubernetesObjectMeta{Name: fmt.Sprintf("web-%05d", i), Namespace: "prod"}, Data: map[string][]byte{"tls.crt": data}}
		}
		path := filepath.Join(b.TempDir(), "bundle.pem")
		writeBenchmarkBundle(b, path, size)
		for _, tc := range []struct {
			name string
			opts config.Metrics
		}{
			{"v2", config.Metrics{}},
			{"v3", config.Metrics{Format: "v3"}},
			{"dates", config.Metrics{Format: "v3", CertificateInfo: &off}},
			{"san", config.Metrics{Format: "v3", CertificateSAN: true}},
			{"both", config.Metrics{Format: "both"}},
		} {
			for _, source := range []string{"kubernetes", "file"} {
				b.Run(fmt.Sprintf("%s/%d/%s", source, size, tc.name), func(b *testing.B) {
					b.ReportAllocs()
					var buf bytes.Buffer
					var series int
					for b.Loop() {
						buf.Reset()
						series = 0
						reg := prometheus.NewRegistry()
						var err error
						if source == "file" {
							err = collectFileMetrics(slog.Default(), []string{path}, reg, tc.opts)
						} else {
							err = collectKubernetesSecretMetrics(secrets, nil, reg, tc.opts)
						}
						if err != nil {
							b.Fatal(err)
						}
						families, err := reg.Gather()
						if err != nil {
							b.Fatal(err)
						}
						for _, f := range families {
							series += len(f.Metric)
							if _, err := expfmt.MetricFamilyToText(&buf, f); err != nil {
								b.Fatal(err)
							}
						}
					}
					var compressed bytes.Buffer
					z := gzip.NewWriter(&compressed)
					if _, err := z.Write(buf.Bytes()); err != nil {
						b.Fatal(err)
					}
					if err := z.Close(); err != nil {
						b.Fatal(err)
					}
					b.ReportMetric(float64(series), "series")
					b.ReportMetric(float64(buf.Len()), "text-B")
					b.ReportMetric(float64(compressed.Len()), "gzip-B")
				})
			}
		}
	}
}

func writeBenchmarkBundle(b *testing.B, path string, size int) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		b.Fatal(err)
	}
	var buf bytes.Buffer
	c := &x509.Certificate{NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"example.org", "www.example.org"}}
	for i := 1; i <= size; i++ {
		c.SerialNumber = big.NewInt(int64(i))
		der, err := x509.CreateCertificate(rand.Reader, c, c, pub, key)
		if err != nil {
			b.Fatal(err)
		}
		if err := pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: der}); err != nil {
			b.Fatal(err)
		}
	}
	if err := os.WriteFile(path, buf.Bytes(), 0600); err != nil {
		b.Fatal(err)
	}
}
