package scraper

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"sync"
	"time"

	retry "github.com/avast/retry-go/v5"
	"go.opentelemetry.io/contrib/instrumentation/google.golang.org/grpc/otelgrpc"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/stats"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/kubewarden/network-enforcer/internal/certsource"
	"github.com/kubewarden/network-enforcer/internal/ringbuf"
	"github.com/kubewarden/network-enforcer/internal/telemetry"
	"github.com/kubewarden/network-enforcer/internal/types"
)

const (
	tracerScope       = "internal/scraper"
	spanNameConnect   = "scraper.connect"
	spanNameAggregate = "scraper.aggregate"

	// connectSpanLimit is the maximum time that the connect span waits for the first Recv result.
	connectSpanLimit = 5 * time.Second
)

func isContextCancellation(err error) bool {
	return errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}

// resolveTLSServerName returns override when set, otherwise the host from endpoint (host:port).
// peer names the remote in error messages (e.g. "Hubble Relay", "Goldmane").
func resolveTLSServerName(endpoint, override, peer string) (string, error) {
	if override != "" {
		return override, nil
	}
	host, _, err := net.SplitHostPort(endpoint)
	if err != nil {
		return "", fmt.Errorf("invalid %s endpoint %q: %w", peer, endpoint, err)
	}
	return host, nil
}

// streamDialOptions returns the dial options for a flow stream.
// If authority is empty, gRPC uses the endpoint host.
func streamDialOptions(creds credentials.TransportCredentials, authority string) []grpc.DialOption {
	opts := []grpc.DialOption{
		grpc.WithTransportCredentials(creds),
		// The filter stops the span for the long-lived stream. The handler still sends the trace context.
		grpc.WithStatsHandler(otelgrpc.NewClientHandler(
			otelgrpc.WithFilter(func(*stats.RPCTagInfo) bool { return false }),
		)),
	}
	// gRPC overwrites tls.Config.ServerName with the channel authority, so the override must be the authority.
	if authority != "" {
		opts = append(opts, grpc.WithAuthority(authority))
	}
	return opts
}

// traceConnect runs connect in the connect span. Call the returned function with each Recv error.
// gRPC reports a server rejection, for example PermissionDenied, only on Recv.
func traceConnect[T any](
	ctx context.Context,
	provider types.Provider,
	endpoint string,
	tlsMode certsource.Mode,
	connect func(context.Context) (*grpc.ClientConn, grpc.ServerStreamingClient[T], error),
) (*grpc.ClientConn, grpc.ServerStreamingClient[T], func(error), error) {
	ctx, span := telemetry.Tracer(tracerScope).Start(ctx, spanNameConnect,
		trace.WithAttributes(
			attribute.String("provider", string(provider)),
			attribute.String("endpoint", endpoint),
			attribute.String("tls_mode", string(tlsMode)),
		),
	)
	finish := func(err error) {
		defer span.End()
		if err != nil && !isScrapeWorkerCancellation(ctx, err) {
			span.RecordError(err)
			span.SetStatus(codes.Error, err.Error())
		}
	}

	conn, stream, err := connect(ctx)
	if err != nil {
		finish(err)
		return nil, nil, nil, err
	}

	var once sync.Once
	// The limit ends only the span. The stream continues to wait for flows.
	timer := time.AfterFunc(connectSpanLimit, func() {
		once.Do(func() {
			span.SetAttributes(attribute.String("connect.first_result", "timeout"))
			finish(nil)
		})
	})
	endSpan := func(err error) {
		once.Do(func() {
			timer.Stop()
			finish(err)
		})
	}
	return conn, stream, endSpan, nil
}

func runStreamWithReconnect(
	ctx context.Context,
	logger *slog.Logger,
	name string,
	stream func(context.Context, *bool) error,
) error {
	const (
		reconnectMinBackoff         = 1 * time.Second
		reconnectMaxBackoff         = 30 * time.Second
		maxConsecutiveFailures uint = 5
	)
	for {
		successfulConnection := false
		err := retry.New(
			retry.Context(ctx),
			retry.Attempts(maxConsecutiveFailures),
			retry.Delay(reconnectMinBackoff),
			retry.DelayType(retry.BackOffDelay),
			retry.MaxDelay(reconnectMaxBackoff),
			retry.RetryIf(func(err error) bool {
				if isContextCancellation(err) ||
					successfulConnection {
					// every time we stop a successful stream, we will do a fresh retry
					return false
				}
				return true
			}),
			retry.OnRetry(func(n uint, retryErr error) {
				logger.WarnContext(ctx, name+" scraper stream failed before processing flows, retrying",
					"attempt", n+1,
					"maxAttempts", maxConsecutiveFailures,
					"error", retryErr,
				)
			}),
		).Do(func() error {
			return stream(ctx, &successfulConnection)
		})
		if isContextCancellation(err) || ctx.Err() != nil {
			break
		}
		if !successfulConnection {
			return fmt.Errorf("%s scraper stopped after %d consecutive failures: %w",
				strings.ToLower(name), maxConsecutiveFailures, err)
		}
		// The stream was interrupted after a successful connection: back off
		logger.WarnContext(ctx, name+" scraper stream connection was interrupted, retrying",
			"error", err,
		)
		select {
		case <-ctx.Done():
			logger.InfoContext(ctx, name+" scraper shutting down due to context cancel")
			return nil
		case <-time.After(reconnectMinBackoff):
			continue
		}
	}
	logger.InfoContext(ctx, name+" scraper shutting down due to context cancel")
	//nolint:nilerr // ignore context cancellation errors
	return nil
}

func marshalFlow(flow any) (json.RawMessage, error) {
	if msg, ok := flow.(proto.Message); ok {
		raw, err := protojson.Marshal(msg)
		if err != nil {
			return nil, fmt.Errorf("failed to marshal proto flow: %w", err)
		}
		return raw, nil
	}

	raw, err := json.Marshal(flow)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal flow: %w", err)
	}
	return raw, nil
}

func dumpFlow(
	ctx context.Context,
	logger *slog.Logger,
	buf *ringbuf.Buffer[json.RawMessage],
	record any,
) {
	if buf == nil {
		return
	}

	marshaled, err := marshalFlow(record)
	if err != nil {
		logger.WarnContext(ctx, "Failed to marshal flow debug data", "error", err)
		return
	}

	// for now we don't keep track of the drops since this buffer is supposed to drop if nobody is reading from it
	_ = buf.Record(marshaled)
}
