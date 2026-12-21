package prober

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/bmatcuk/doublestar/v2"
	"github.com/piotrkochan/ssl_exporter/v2/config"
	"github.com/prometheus/client_golang/prometheus"
)

// ProbeFile collects certificate metrics from local files
func ProbeFile(ctx context.Context, logger *slog.Logger, target string, module config.Module, registry *prometheus.Registry) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("file probe: %w", err)
	}

	errCh := make(chan error, 1)

	go func() {
		files, err := doublestar.Glob(target)
		if err != nil {
			errCh <- err
			return
		}

		if len(files) == 0 {
			errCh <- fmt.Errorf("No files found")
		} else {
			errCh <- collectFileMetrics(logger, files, registry, module.Metrics)
		}
	}()

	select {
	case <-ctx.Done():
		return fmt.Errorf("file probe: %w", ctx.Err())
	case err := <-errCh:
		return err
	}
}
