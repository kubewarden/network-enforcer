package scraper

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	otellog "go.opentelemetry.io/otel/log"
	"go.opentelemetry.io/otel/trace"
	"google.golang.org/grpc"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/kubewarden/network-enforcer/internal/certsource"
	"github.com/kubewarden/network-enforcer/internal/metrics"
	"github.com/kubewarden/network-enforcer/internal/ringbuf"
	pb "github.com/kubewarden/network-enforcer/internal/scraper/goldmane"
	"github.com/kubewarden/network-enforcer/internal/telemetry"
	"github.com/kubewarden/network-enforcer/internal/tlsutil"
	"github.com/kubewarden/network-enforcer/internal/types"
	"github.com/kubewarden/network-enforcer/internal/violation"
)

const (
	calicoAggregationInterval = 15
)

type CalicoScraperConfig struct {
	client.Client

	Endpoint                string
	EnqueueLearningEvent    LearningEnqueueFunc
	Logger                  *slog.Logger
	Instruments             *metrics.Instruments
	ViolationOtelLogger     otellog.Logger
	ViolationTracerProvider trace.TracerProvider
	ViolationBuffer         *ringbuf.Buffer[violation.Observation]
	FlowDumperBuffer        *ringbuf.Buffer[json.RawMessage]
	// CertSource supplies Goldmane mTLS material.
	// Required; Goldmane rejects plaintext connections.
	// Material is re-read on every dial so CA rotation is picked up on reconnect.
	CertSource    certsource.Source
	TLSServerName string
	TLSMode       certsource.Mode
}

type CalicoScraper struct {
	CalicoScraperConfig
}

func NewCalicoScraper(conf CalicoScraperConfig) *CalicoScraper {
	return &CalicoScraper{CalicoScraperConfig: conf}
}

func (s *CalicoScraper) Start(ctx context.Context) error {
	defer s.Logger.InfoContext(ctx, "calico scraper has stopped")
	s.Logger.InfoContext(ctx, "Starting Calico scraper")
	return runStreamWithReconnect(ctx, s.Logger, "Calico", s.stream)
}

// TLSServerName overrides the endpoint host for SNI/authority when set.
// Material is re-read on every call, so rotation is picked up on the next reconnect.
func (s *CalicoScraper) dialOptions(ctx context.Context) ([]grpc.DialOption, error) {
	if s.CertSource == nil {
		return nil, errors.New("goldmane requires TLS credentials; set --provider-tls-mode=existingSecret or issuer")
	}
	serverName, err := resolveTLSServerName(s.Endpoint, s.TLSServerName, "Goldmane")
	if err != nil {
		return nil, err
	}
	caPEM, certPEM, keyPEM, err := s.CertSource.Get(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to load TLS credentials for Goldmane: %w", err)
	}
	creds, err := tlsutil.ClientCredentialsFromPEM(caPEM, certPEM, keyPEM, serverName)
	if err != nil {
		return nil, fmt.Errorf("failed to build TLS credentials for Goldmane: %w", err)
	}
	s.Logger.InfoContext(ctx, "Using TLS credentials for Goldmane connection", "serverName", serverName)

	return streamDialOptions(creds, s.TLSServerName), nil
}

func (s *CalicoScraper) newGoldmaneClient(ctx context.Context) (*grpc.ClientConn, error) {
	opts, err := s.dialOptions(ctx)
	if err != nil {
		return nil, err
	}
	conn, connErr := grpc.NewClient(s.Endpoint, opts...)
	if connErr != nil {
		return nil, fmt.Errorf("failed to connect to Goldmane: %w", connErr)
	}
	return conn, nil
}

func (s *CalicoScraper) connect(
	ctx context.Context,
) (*grpc.ClientConn, grpc.ServerStreamingClient[pb.FlowResult], error) {
	conn, err := s.newGoldmaneClient(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to create Goldmane client: %w", err)
	}

	req := &pb.FlowStreamRequest{
		StartTimeGte: 0,
		Filter: &pb.Filter{
			Actions: []pb.Action{pb.Action_Allow, pb.Action_Deny},
		},
		AggregationInterval: calicoAggregationInterval,
	}

	s.Logger.InfoContext(ctx, "Starting to watch Calico flows from Goldmane")
	innerClient, err := pb.NewFlowsClient(conn).Stream(ctx, req)
	if err != nil {
		_ = conn.Close()
		return nil, nil, fmt.Errorf("failed to stream flows from Goldmane: %w", err)
	}
	return conn, innerClient, nil
}

func (s *CalicoScraper) stream(ctx context.Context, successfulConnection *bool) error {
	*successfulConnection = false
	conn, innerClient, endSpan, err := traceConnect(ctx, types.ProviderCalico, s.Endpoint, s.TLSMode, s.connect)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := conn.Close(); closeErr != nil {
			s.Logger.WarnContext(ctx, "Failed to close Goldmane connection", "error", closeErr)
		}
	}()

	for {
		flowResult, recvErr := innerClient.Recv()
		endSpan(recvErr)
		if recvErr != nil {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("error receiving flow from Goldmane: %w", recvErr)
		}
		*successfulConnection = true
		s.handleFlow(ctx, flowResult)
	}
}

func (s *CalicoScraper) handleFlow(ctx context.Context, flowResult *pb.FlowResult) {
	ctx, span := telemetry.Tracer(tracerScope).Start(ctx, spanNameAggregate,
		trace.WithAttributes(attribute.String("provider", string(types.ProviderCalico))),
	)
	defer span.End()

	s.Instruments.RecordFlow(ctx, types.ProviderCalico)
	dumpFlow(ctx, s.Logger, s.FlowDumperBuffer, flowResult)

	result := resolveParsedFlow(ctx, s.resolve, s.Client, parseCalicoFlow(flowResult))
	switch result.outcome {
	case processFlowOutcomeSkip:
	case processFlowOutcomeError:
		span.SetStatus(codes.Error, result.err.Error())
		s.Logger.ErrorContext(ctx, "Failed to process flow",
			"flow", flowResult,
			"error", result.err,
		)
	case processFlowOutcomeEnqueue:
		if s.EnqueueLearningEvent != nil && !s.EnqueueLearningEvent(result.event) {
			s.Logger.WarnContext(ctx, "Failed to enqueue learning event, channel is full")
		}
	case processFlowOutcomeViolation:
		denyCtx, denySpan := violation.StartDenySpan(
			ctx, s.ViolationTracerProvider, types.ProviderCalico, result.observation)
		s.Logger.InfoContext(denyCtx, "Received violation", "violation", result.observation)
		s.Instruments.RecordDeny(denyCtx, types.ProviderCalico, result.observation.Action)
		violation.EmitOtelLog(denyCtx, s.ViolationOtelLogger, result.observation)
		denySpan.End()
		if dropped := s.ViolationBuffer.Record(violation.WithDenyTrace(ctx, denyCtx, result.observation)); dropped {
			s.Logger.WarnContext(denyCtx, "Violation buffer is full, dropped the oldest violation")
		}
	default:
		s.Logger.ErrorContext(ctx, "Failed to process flow",
			"flow", flowResult,
			"error", "unknown flow outcome",
		)
	}
}
