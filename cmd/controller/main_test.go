/*
Copyright 2026.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-logr/logr"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	otellog "go.opentelemetry.io/otel/log"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"
	tracenoop "go.opentelemetry.io/otel/trace/noop"
	"google.golang.org/grpc"
	"k8s.io/apimachinery/pkg/labels"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	"sigs.k8s.io/controller-runtime/pkg/manager"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/kubewarden/network-enforcer/internal/certsource"
	"github.com/kubewarden/network-enforcer/internal/grpcexporter"
	"github.com/kubewarden/network-enforcer/internal/metrics"
	"github.com/kubewarden/network-enforcer/internal/ringbuf"
	"github.com/kubewarden/network-enforcer/internal/scraper"
	"github.com/kubewarden/network-enforcer/internal/types"
	"github.com/kubewarden/network-enforcer/internal/violation"
	agentv1 "github.com/kubewarden/network-enforcer/proto/agent/v1"
)

// stubManager only implements GetAPIReader for newProviderCertSource tests.
type stubManager struct {
	manager.Manager

	reader client.Reader
}

func (s stubManager) GetAPIReader() client.Reader {
	return s.reader
}

func TestConfigureWNPStatusSync(t *testing.T) {
	t.Parallel()
	conf := &config{provider: providerConfig{name: string(types.ProviderCilium)}}
	conf.wnpStatusSyncConfig.UpdateInterval = time.Second
	logger := sdklog.NewLoggerProvider().Logger(t.Name())
	buffer := ringbuf.New[violation.Observation]()
	provider := sdktrace.NewTracerProvider()
	instruments := &metrics.Instruments{}

	configureWNPStatusSync(conf, logger, buffer, provider, instruments)

	got := conf.wnpStatusSyncConfig
	require.Equal(t, time.Second, got.UpdateInterval)
	require.Same(t, logger, got.EventLogger)
	require.Same(t, buffer, got.ViolationBuffer)
	require.Same(t, ctrlmetrics.Registry, got.MetricsRegisterer)
	require.Equal(t, types.ProviderCilium, got.Provider)
	require.Same(t, instruments, got.Instruments)
	require.Same(t, provider, got.ViolationTracerProvider)
}

func TestNewLoggerKeepsLogrOutput(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer
	logger := logr.FromSlogHandler(newLogger(&buf, slog.LevelInfo).Handler())
	logger.WithName("controller-runtime").WithValues("controller", "test").Error(errors.New("boom"), "Reconciler error")

	var record map[string]any
	require.NoError(t, json.Unmarshal(buf.Bytes(), &record))
	delete(record, slog.TimeKey)
	require.Equal(t, map[string]any{
		"level":      "ERROR",
		"msg":        "Reconciler error",
		"component":  "controller",
		"controller": "test",
		"logger":     "controller-runtime",
		"err":        "boom",
	}, record)
}

func TestNewLoggerFiltersByLogLevel(t *testing.T) {
	t.Parallel()

	cases := []struct {
		logLevel string
		want     []string
	}{
		{logLevel: "debug", want: []string{"debug", "info", "warn", "error"}},
		{logLevel: "info", want: []string{"info", "warn", "error"}},
		{logLevel: "warn", want: []string{"warn", "error"}},
		{logLevel: "error", want: []string{"error"}},
	}

	for _, tc := range cases {
		t.Run(tc.logLevel, func(t *testing.T) {
			t.Parallel()

			level, err := parseLogLevel(tc.logLevel)
			require.NoError(t, err)

			var buf bytes.Buffer
			logger := newLogger(&buf, level)
			logger.DebugContext(t.Context(), "debug")
			logger.InfoContext(t.Context(), "info")
			logger.WarnContext(t.Context(), "warn")
			logger.ErrorContext(t.Context(), "error")

			var got []string
			for line := range strings.Lines(buf.String()) {
				var record struct {
					Msg string `json:"msg"`
				}
				require.NoError(t, json.Unmarshal([]byte(line), &record))
				got = append(got, record.Msg)
			}
			require.Equal(t, tc.want, got)
		})
	}
}

func TestValidateCalicoTLSMode(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		tlsMode string
		wantErr string
	}{
		{
			name:    "rejects insecure",
			tlsMode: string(certsource.ModeInsecure),
			wantErr: `calico provider does not support TLS mode "insecure"; use existingSecret or issuer`,
		},
		{
			name:    "allows existingSecret",
			tlsMode: string(certsource.ModeExistingSecret),
		},
		{
			name:    "allows issuer",
			tlsMode: string(certsource.ModeIssuer),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			err := validateCalicoTLSMode(tc.tlsMode)
			if tc.wantErr != "" {
				require.EqualError(t, err, tc.wantErr)
				return
			}
			require.NoError(t, err)
		})
	}
}

func TestParseLearningNamespaceSelector(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name     string
		value    string
		wantNil  bool
		wantErr  bool
		matching map[string]string
	}{
		{name: "empty disables learning", value: " ", wantNil: true},
		{name: "chart default matches all namespaces",
			value:    `{"matchExpressions":[{"key":"kubernetes.io/metadata.name","operator":"Exists"}]}`,
			matching: map[string]string{"kubernetes.io/metadata.name": "default"}},
		{name: "match labels", value: `{"matchLabels":{"env":"prod"}}`, matching: map[string]string{"env": "prod"}},
		{name: "rejects empty selector", value: `{}`, wantErr: true},
		{name: "rejects non JSON object", value: `env=prod`, wantErr: true},
		{name: "rejects invalid operator",
			value: `{"matchExpressions":[{"key":"env","operator":"Bad"}]}`, wantErr: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			selector, err := parseLearningNamespaceSelector(tc.value)
			if tc.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			if tc.wantNil {
				require.Nil(t, selector)
				return
			}
			require.True(t, selector.Matches(labels.Set(tc.matching)))
			require.False(t, selector.Matches(labels.Set{}))
		})
	}
}

func TestNewProviderCertSource(t *testing.T) {
	t.Parallel()

	mgr := stubManager{reader: fake.NewClientBuilder().Build()}

	cases := []struct {
		name    string
		conf    *config
		wantNil bool
		wantErr bool
	}{
		{
			name: "insecure returns nil source",
			conf: &config{
				provider: providerConfig{tlsMode: string(certsource.ModeInsecure)},
			},
			wantNil: true,
		},
		{
			name: "existingSecret API source",
			conf: &config{
				provider: providerConfig{
					tlsMode:        string(certsource.ModeExistingSecret),
					tlsCertSecret:  "calico-system/goldmane-key-pair",
					tlsCAConfigMap: "calico-system/goldmane-ca-bundle",
				},
			},
		},
		{
			name: "existingSecret rejects incomplete flags",
			conf: &config{
				provider: providerConfig{tlsMode: string(certsource.ModeExistingSecret)},
			},
			wantNil: true,
			wantErr: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			src, err := newProviderCertSource(mgr, tc.conf)
			if tc.wantErr {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
			if tc.wantNil {
				require.Nil(t, src)
			} else {
				require.NotNil(t, src)
			}
		})
	}
}

func TestSetupTelemetryReportsInvalidEndpoint(t *testing.T) {
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "collector:4317")
	propagator := otel.GetTextMapPropagator()
	t.Cleanup(func() { otel.SetTextMapPropagator(propagator) })

	logger, clientProvider, violationProvider, shutdown, err := setupTelemetry(t.Context(), slog.Default())
	require.ErrorContains(t, err, "failed to initialize telemetry: invalid OTLP endpoint")
	require.Nil(t, logger)
	require.Nil(t, clientProvider)
	require.Nil(t, violationProvider)
	require.Nil(t, shutdown)
}

func TestSetupTelemetryFlushesAfterCancellation(t *testing.T) {
	tracerProvider, meterProvider := otel.GetTracerProvider(), otel.GetMeterProvider()
	propagator := otel.GetTextMapPropagator()
	t.Cleanup(func() {
		otel.SetTracerProvider(tracerProvider)
		otel.SetMeterProvider(meterProvider)
		otel.SetTextMapPropagator(propagator)
	})

	var receivedLogs atomic.Bool
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/logs", func(w http.ResponseWriter, _ *http.Request) {
		receivedLogs.Store(true)
		w.Header().Set("Content-Type", "application/x-protobuf")
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("POST /v1/metrics", func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "metrics rejected", http.StatusBadRequest)
	})
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", server.URL)
	t.Setenv("OTEL_EXPORTER_OTLP_PROTOCOL", "http/protobuf")
	t.Setenv("OTEL_EXPORTER_OTLP_LOGS_ENDPOINT", "")
	t.Setenv("OTEL_EXPORTER_OTLP_METRICS_ENDPOINT", "")

	var output bytes.Buffer
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	logger, clientProvider, violationProvider, shutdown, err := setupTelemetry(
		ctx, slog.New(slog.NewTextHandler(&output, nil)))
	require.NoError(t, err)
	t.Cleanup(shutdown)
	require.NotNil(t, logger)
	require.NotNil(t, clientProvider)
	require.NotNil(t, violationProvider)
	require.Contains(t, output.String(), "OTLP violation telemetry enabled")

	var record otellog.Record
	record.SetBody(attribute.StringValue("policy_violation_acknowledged"))
	logger.Emit(ctx, record)
	counter, err := otel.Meter("test").Int64Counter("test_counter")
	require.NoError(t, err)
	counter.Add(ctx, 1)

	cancel()
	shutdown()
	require.True(t, receivedLogs.Load())
	require.Contains(t, output.String(), "failed to shutdown telemetry")
	require.Contains(t, output.String(), "metrics rejected")
}

func TestRunRejectsInvalidAgentReceiveSize(t *testing.T) {
	t.Parallel()

	conf := &config{
		provider: providerConfig{name: "istio"},
		agent:    agentConfig{namespace: "test", maxRecvMsgSize: 0},
	}
	require.EqualError(t, run(slog.Default(), conf), "--agent-grpc-max-recv-msg-size must be positive")
}

func TestResolveAgentNamespace(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name       string
		override   string
		contents   string
		createFile bool
		want       string
		wantErr    string
	}{
		{name: "service account", contents: "controller-system\n", createFile: true, want: "controller-system"},
		{name: "explicit override without service account", override: "local-agents", want: "local-agents"},
		{
			name:       "explicit override wins",
			override:   "other-agents",
			contents:   "controller-system",
			createFile: true,
			want:       "other-agents",
		},
		{name: "missing service account", wantErr: "set --agent-namespace outside a Pod"},
		{name: "empty service account namespace", contents: "\n", createFile: true, wantErr: "namespace is empty"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "namespace")
			if tc.createFile {
				require.NoError(t, os.WriteFile(path, []byte(tc.contents), 0o600))
			}
			got, err := resolveAgentNamespace(tc.override, path)
			if tc.wantErr != "" {
				require.ErrorContains(t, err, tc.wantErr)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.want, got)
		})
	}
}

func TestAgentTLSFlags(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name     string
		args     []string
		wantMTLS bool
	}{
		{name: "enables mTLS by default", wantMTLS: true},
		{name: "allows explicit opt-out", args: []string{"--agent-grpc-mtls-enabled=false"}},
		{name: "allows explicit opt-in", args: []string{"--agent-grpc-mtls-enabled=true"}, wantMTLS: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			flags := flag.NewFlagSet("test", flag.ContinueOnError)
			var conf agentConfig
			registerAgentTLSFlags(flags, &conf)
			args := append([]string{"--agent-grpc-mtls-cert-dir=/etc/network-enforcer/certs"}, tc.args...)
			require.NoError(t, flags.Parse(args))
			require.Equal(t, tc.wantMTLS, conf.mtlsEnabled)
			require.Equal(t, "/etc/network-enforcer/certs", conf.certDirPath)
		})
	}
}

func TestNewAgentClientFactory(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		conf    *config
		wantErr bool
	}{
		{
			name: "mTLS disabled returns plaintext factory",
			conf: &config{
				agent: agentConfig{mtlsEnabled: false},
			},
		},
		{
			name: "mTLS enabled rejects a missing cert dir",
			conf: &config{
				agent: agentConfig{mtlsEnabled: true, certDirPath: "/does/not/exist"},
			},
			wantErr: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			factory, err := newAgentClientFactory(tc.conf, nil)
			if tc.wantErr {
				require.Error(t, err)
				require.Nil(t, factory)
				return
			}
			require.NoError(t, err)
			require.NotNil(t, factory)
		})
	}
}

func TestRunWiresAgentTracerProvider(t *testing.T) {
	restoreMetricTestGlobals(t)
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "")

	testEnv := &envtest.Environment{
		CRDDirectoryPaths:     []string{filepath.Join("..", "..", "charts", "network-enforcer", "templates", "crd")},
		ErrorIfCRDPathMissing: true,
	}
	_, err := testEnv.Start()
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, testEnv.Stop()) })
	kubeconfig := filepath.Join(t.TempDir(), "kubeconfig")
	require.NoError(t, os.WriteFile(kubeconfig, testEnv.KubeConfig, 0o600))
	t.Setenv("KUBECONFIG", kubeconfig)

	conf := &config{
		provider: providerConfig{name: string(types.ProviderIstio)},
		agent: agentConfig{
			mtlsEnabled:    true,
			certDirPath:    filepath.Join(t.TempDir(), "missing"),
			namespace:      "default",
			grpcPort:       scraper.DefaultAgentGRPCPort,
			pollInterval:   scraper.DefaultAgentPollInterval,
			scrapeTimeout:  scraper.DefaultAgentScrapeTimeout,
			maxInFlight:    scraper.DefaultAgentMaxInFlight,
			maxRecvMsgSize: grpcexporter.DefaultAgentMaxRecvMsgSize,
		},
		metrics:   metricsConf{Addr: "0"},
		probeAddr: "0",
	}
	err = run(slog.New(slog.DiscardHandler), conf)
	require.ErrorContains(t, err, "unable to create agent client factory")
}

type testAgentService struct {
	agentv1.UnimplementedAgentServiceServer
}

func (testAgentService) ScrapeEvents(
	context.Context,
	*agentv1.ScrapeEventsRequest,
) (*agentv1.ScrapeEventsResponse, error) {
	return &agentv1.ScrapeEventsResponse{Events: []*agentv1.Event{{RawRecord: []byte("event")}}}, nil
}

func TestNewAgentClientFactoryRecordsScrapeSpanWithConfiguredProvider(t *testing.T) {
	restoreMetricTestGlobals(t)
	otel.SetTracerProvider(tracenoop.NewTracerProvider())

	recorder := tracetest.NewSpanRecorder()
	provider := sdktrace.NewTracerProvider(
		sdktrace.WithSampler(sdktrace.AlwaysSample()),
		sdktrace.WithSpanProcessor(recorder),
	)
	t.Cleanup(func() { require.NoError(t, provider.Shutdown(context.Background())) })

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	server := grpc.NewServer()
	agentv1.RegisterAgentServiceServer(server, testAgentService{})
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)

	factory, err := newAgentClientFactory(&config{agent: agentConfig{mtlsEnabled: false}}, provider)
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	client, err := factory.Dial(ctx, listener.Addr().String(), "agent-pod")
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })
	events, err := client.ScrapeEvents(ctx)
	require.NoError(t, err)
	require.Len(t, events, 1)

	require.Eventually(t, func() bool { return len(recorder.Ended()) == 1 }, time.Second, time.Millisecond)
	span := recorder.Ended()[0]
	require.Equal(t, strings.TrimPrefix(agentv1.AgentService_ScrapeEvents_FullMethodName, "/"), span.Name())
	require.Equal(t, trace.SpanKindClient, span.SpanKind())
}
