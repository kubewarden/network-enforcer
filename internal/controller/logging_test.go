package controller

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"

	"github.com/go-logr/logr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/kubewarden/network-enforcer/internal/telemetry"
)

func TestLoggerFromContext_AddsTraceIDsForLogrBridge(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer
	slogger := slog.New(telemetry.NewTraceContextHandler(
		slog.NewJSONHandler(&buf, nil),
	)).With("component", "controller")
	ctxLogger := logr.FromSlogHandler(slogger.Handler()).WithValues("controller", "workloadnetworkpolicy")

	tracerProvider := sdktrace.NewTracerProvider()
	t.Cleanup(func() { _ = tracerProvider.Shutdown(context.Background()) })
	ctx, span := tracerProvider.Tracer("test").Start(t.Context(), "reconcile")
	defer span.End()
	ctx = log.IntoContext(ctx, ctxLogger)

	loggerFromContext(ctx).Info("hello")

	var record map[string]any
	require.NoError(t, json.Unmarshal(buf.Bytes(), &record))
	assert.Equal(t, "controller", record["component"])
	assert.Equal(t, "workloadnetworkpolicy", record["controller"])
	assert.Equal(t, span.SpanContext().TraceID().String(), record["trace_id"])
	assert.Equal(t, span.SpanContext().SpanID().String(), record["span_id"])
	assert.Equal(t, 1, strings.Count(buf.String(), `"trace_id"`))
	assert.Equal(t, 1, strings.Count(buf.String(), `"span_id"`))
}

func TestLoggerFromContext_NoSpanLeavesRecordUnchanged(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer
	slogger := slog.New(telemetry.NewTraceContextHandler(
		slog.NewJSONHandler(&buf, nil),
	))
	ctx := log.IntoContext(t.Context(), logr.FromSlogHandler(slogger.Handler()))

	loggerFromContext(ctx).Info("hello")

	var record map[string]any
	require.NoError(t, json.Unmarshal(buf.Bytes(), &record))
	assert.NotContains(t, record, "trace_id")
	assert.NotContains(t, record, "span_id")
}
