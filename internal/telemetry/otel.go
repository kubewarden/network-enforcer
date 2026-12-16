package telemetry

import (
	"context"
	"errors"
	"fmt"
	"os"
	"runtime/debug"
	"sync"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlplog/otlploggrpc"
	"go.opentelemetry.io/otel/exporters/otlp/otlplog/otlploghttp"
	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetricgrpc"
	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetrichttp"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	otellog "go.opentelemetry.io/otel/log"
	"go.opentelemetry.io/otel/propagation"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	semconv "go.opentelemetry.io/otel/semconv/v1.45.0"
	"go.opentelemetry.io/otel/trace"
	tracenoop "go.opentelemetry.io/otel/trace/noop"

	"github.com/kubewarden/network-enforcer/internal/types/otlp"
)

const (
	envOTLPEndpoint         = "OTEL_EXPORTER_OTLP_ENDPOINT"
	envOTLPProtocol         = "OTEL_EXPORTER_OTLP_PROTOCOL"
	serviceName             = "network-enforcer"
	violationLoggerScope    = "network-enforcer"
	rollbackShutdownTimeout = 5 * time.Second
	shutdownSignalCount     = 3
)

type ShutdownFunc func(context.Context) error

type Option func(*setupConfig)

type setupConfig struct {
	metricProducers []sdkmetric.Producer
}

func WithMetricProducer(producer sdkmetric.Producer) Option {
	return func(config *setupConfig) {
		if producer != nil {
			config.metricProducers = append(config.metricProducers, producer)
		}
	}
}

func BuildVersion() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return ""
	}
	return info.Main.Version
}

func NewViolationLogger(
	ctx context.Context,
	protocol string,
) (otellog.Logger, func(context.Context) error, error) {
	proto, err := otlp.Parse(protocol)
	if err != nil {
		return nil, nil, err
	}
	res := buildResource(ctx, serviceName, BuildVersion())
	logger, provider, err := newLogProvider(ctx, proto, res)
	if err != nil {
		return nil, nil, err
	}
	return logger, provider.Shutdown, nil
}

func Setup(
	ctx context.Context,
	serviceName,
	serviceVersion string,
	opts ...Option,
) (otellog.Logger, trace.TracerProvider, ShutdownFunc, error) {
	otel.SetTextMapPropagator(propagation.NewCompositeTextMapPropagator(
		propagation.TraceContext{},
		propagation.Baggage{},
	))

	endpoint := os.Getenv(envOTLPEndpoint)
	if endpoint == "" {
		return nil, tracenoop.NewTracerProvider(), func(context.Context) error { return nil }, nil
	}
	if err := otlp.ValidateEndpoint(endpoint); err != nil {
		return nil, nil, nil, err
	}
	protocol, err := otlp.Parse(os.Getenv(envOTLPProtocol))
	if err != nil {
		return nil, nil, nil, err
	}
	res := buildResource(ctx, serviceName, serviceVersion)
	traceExporter, err := newTraceExporter(ctx, protocol)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("creating OTLP trace exporter: %w", err)
	}
	metricExporter, err := newMetricExporter(ctx, protocol)
	if err != nil {
		rollbackCtx, cancel := context.WithTimeout(context.Background(), rollbackShutdownTimeout)
		defer cancel()
		return nil, nil, nil, errors.Join(
			fmt.Errorf("creating OTLP metric exporter: %w", err),
			traceExporter.Shutdown(rollbackCtx),
		)
	}
	logger, logProvider, err := newLogProvider(ctx, protocol, res)
	if err != nil {
		rollbackCtx, cancel := context.WithTimeout(context.Background(), rollbackShutdownTimeout)
		defer cancel()
		return nil, nil, nil, errors.Join(
			err,
			traceExporter.Shutdown(rollbackCtx),
			metricExporter.Shutdown(rollbackCtx),
		)
	}
	spanProcessor := sdktrace.NewBatchSpanProcessor(traceExporter)
	tracerProvider := sdktrace.NewTracerProvider(
		sdktrace.WithSpanProcessor(spanProcessor),
		sdktrace.WithResource(res),
	)
	clientProvider := sdktrace.NewTracerProvider(
		sdktrace.WithSpanProcessor(spanProcessor),
		sdktrace.WithResource(res),
		sdktrace.WithSampler(sdktrace.ParentBased(sdktrace.NeverSample())),
	)
	meterProvider := sdkmetric.NewMeterProvider(
		sdkmetric.WithReader(sdkmetric.NewPeriodicReader(metricExporter, metricReaderOptions(opts)...)),
		sdkmetric.WithResource(res),
	)
	otel.SetTracerProvider(tracerProvider)
	otel.SetMeterProvider(meterProvider)

	return logger, clientProvider, newShutdown(logProvider, tracerProvider, clientProvider, meterProvider), nil
}

func newTraceExporter(ctx context.Context, protocol otlp.Protocol) (sdktrace.SpanExporter, error) {
	if protocol == otlp.HTTPProtobuf {
		return otlptracehttp.New(ctx)
	}
	return otlptracegrpc.New(ctx)
}

func newMetricExporter(ctx context.Context, protocol otlp.Protocol) (sdkmetric.Exporter, error) {
	if protocol == otlp.HTTPProtobuf {
		return otlpmetrichttp.New(ctx)
	}
	return otlpmetricgrpc.New(ctx)
}

func metricReaderOptions(opts []Option) []sdkmetric.PeriodicReaderOption {
	var config setupConfig
	for _, opt := range opts {
		opt(&config)
	}
	readerOpts := make([]sdkmetric.PeriodicReaderOption, 0, len(config.metricProducers))
	for _, producer := range config.metricProducers {
		readerOpts = append(readerOpts, sdkmetric.WithProducer(producer))
	}
	return readerOpts
}

func newShutdown(
	logProvider *sdklog.LoggerProvider,
	tracerProvider *sdktrace.TracerProvider,
	clientProvider *sdktrace.TracerProvider,
	meterProvider *sdkmetric.MeterProvider,
) ShutdownFunc {
	var once sync.Once
	var shutdownErr error
	done := make(chan struct{})
	return func(ctx context.Context) error {
		once.Do(func() {
			go func() {
				defer close(done)
				var wg sync.WaitGroup
				var errs [shutdownSignalCount]error
				wg.Go(func() { errs[0] = logProvider.Shutdown(ctx) })
				wg.Go(func() {
					errs[1] = errors.Join(tracerProvider.Shutdown(ctx), clientProvider.Shutdown(ctx))
				})
				wg.Go(func() { errs[2] = meterProvider.Shutdown(ctx) })
				wg.Wait()
				shutdownErr = errors.Join(errs[:]...)
			}()
		})
		select {
		case <-done:
			return shutdownErr
		case <-ctx.Done():
			select {
			case <-done:
				return shutdownErr
			default:
				return ctx.Err()
			}
		}
	}
}

func newLogProvider(
	ctx context.Context,
	protocol otlp.Protocol,
	res *resource.Resource,
) (otellog.Logger, *sdklog.LoggerProvider, error) {
	var exporter sdklog.Exporter
	var err error
	switch protocol {
	case otlp.GRPC:
		exporter, err = otlploggrpc.New(ctx)
	case otlp.HTTPProtobuf:
		exporter, err = otlploghttp.New(ctx)
	default:
		return nil, nil, fmt.Errorf("unsupported protocol %q", protocol)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("failed to create OTLP log exporter: %w", err)
	}
	provider := sdklog.NewLoggerProvider(
		sdklog.WithProcessor(sdklog.NewBatchProcessor(exporter)),
		sdklog.WithResource(res),
	)
	return provider.Logger(violationLoggerScope), provider, nil
}

func instanceID() string {
	namespace, name := os.Getenv("K8S_POD_NAMESPACE"), os.Getenv("K8S_POD_NAME")
	if namespace != "" && name != "" {
		return namespace + "/" + name
	}
	if name != "" {
		return name
	}
	hostname, err := os.Hostname()
	if err != nil {
		return "unknown"
	}
	return hostname
}

func buildResource(ctx context.Context, serviceName, serviceVersion string) *resource.Resource {
	attrs := []attribute.KeyValue{
		semconv.ServiceName(serviceName),
		semconv.ServiceVersion(serviceVersion),
		semconv.ServiceInstanceID(instanceID()),
	}
	if name := os.Getenv("K8S_POD_NAME"); name != "" {
		attrs = append(attrs, semconv.K8SPodName(name))
	}
	if namespace := os.Getenv("K8S_POD_NAMESPACE"); namespace != "" {
		attrs = append(attrs, semconv.K8SNamespaceName(namespace))
	}
	res, err := resource.New(ctx,
		resource.WithProcess(),
		resource.WithHost(),
		resource.WithTelemetrySDK(),
		resource.WithAttributes(attrs...),
		resource.WithFromEnv(),
	)
	if err != nil {
		otel.Handle(err)
	}
	return res
}
