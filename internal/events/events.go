// Package events wires the OTLP log exporter for
// policy_violation_acknowledged records. Mirrors runtime-enforcer.
package events

import (
	"context"

	otellog "go.opentelemetry.io/otel/log"

	"github.com/kubewarden/network-enforcer/internal/telemetry"
)

// Init creates an OTEL log provider that exports violation events to an
// OTLP collector. The protocol can be "grpc" or "http/protobuf".
// An empty protocol means "grpc".
//
// The exporter reads its connection settings
// from the OTEL_EXPORTER_OTLP_* environment variables.
func Init(ctx context.Context, protocol string) (otellog.Logger, func(context.Context) error, error) {
	return telemetry.NewViolationLogger(ctx, protocol)
}
