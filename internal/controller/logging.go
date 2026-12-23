package controller

import (
	"context"

	"github.com/go-logr/logr"
	"sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/kubewarden/network-enforcer/internal/telemetry"
)

// loggerFromContext returns the logger from ctx with the identifiers of the active span.
// logr does not send the context to the log handler, so this function adds the identifiers as values.
// Call it after the span starts. Do not put the result back into a context, because the identifiers can occur twice.
func loggerFromContext(ctx context.Context) logr.Logger {
	logger := log.FromContext(ctx)
	if attrs := telemetry.TraceAttrs(ctx); len(attrs) > 0 {
		logger = logger.WithValues(attrs...)
	}
	return logger
}
