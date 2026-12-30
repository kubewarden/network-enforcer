package telemetry

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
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
	violationLoggerScope    = "network-enforcer"
	rollbackShutdownTimeout = 5 * time.Second
)

type ShutdownFunc func(context.Context) error

type Option func(*setupConfig)

type setupConfig struct {
	metricProducers      []sdkmetric.Producer
	prometheusRegisterer prometheus.Registerer
}

func WithMetricProducer(producer sdkmetric.Producer) Option {
	return func(config *setupConfig) {
		if producer != nil {
			config.metricProducers = append(config.metricProducers, producer)
		}
	}
}

// Setup configures the telemetry of the controller.
// It returns the violation logger, the client provider, the violation provider and the shutdown function.
func Setup(
	ctx context.Context,
	serviceName,
	serviceVersion string,
	opts ...Option,
) (otellog.Logger, trace.TracerProvider, trace.TracerProvider, ShutdownFunc, error) {
	otel.SetTextMapPropagator(propagation.NewCompositeTextMapPropagator(
		propagation.TraceContext{},
		propagation.Baggage{},
	))

	var config setupConfig
	for _, opt := range opts {
		opt(&config)
	}
	noop := tracenoop.NewTracerProvider()
	endpoint := os.Getenv(envOTLPEndpoint)
	if endpoint == "" && config.prometheusRegisterer == nil {
		return nil, noop, noop, func(context.Context) error { return nil }, nil
	}
	var protocol otlp.Protocol
	if endpoint != "" {
		if err := otlp.ValidateEndpoint(endpoint); err != nil {
			return nil, nil, nil, nil, err
		}
		var err error
		if protocol, err = otlp.Parse(os.Getenv(envOTLPProtocol)); err != nil {
			return nil, nil, nil, nil, err
		}
	}

	res := buildResource(ctx, serviceName, serviceVersion)
	meterOpts := []sdkmetric.Option{sdkmetric.WithResource(res)}
	var shutdowns []ShutdownFunc
	var promExporter sdkmetric.Reader
	var unregister func()
	if config.prometheusRegisterer != nil {
		var err error
		promExporter, unregister, err = newPrometheusReader(config.prometheusRegisterer)
		if err != nil {
			return nil, nil, nil, nil, err
		}
		meterOpts = append(meterOpts, sdkmetric.WithReader(promExporter))
	}

	var logger otellog.Logger
	var clientProvider, violationProvider trace.TracerProvider = noop, noop
	if endpoint != "" {
		signals, err := setupOTLP(ctx, protocol, res, config.metricProducers)
		if err != nil {
			if unregister != nil {
				unregister()
				err = rollback(err, promExporter.Shutdown)
			}
			return nil, nil, nil, nil, err
		}
		logger = signals.logger
		clientProvider, violationProvider = signals.clientProvider, signals.violationProvider
		meterOpts = append(meterOpts, sdkmetric.WithReader(signals.metricReader))
		shutdowns = append(shutdowns, signals.logProvider.Shutdown, func(ctx context.Context) error {
			return errors.Join(signals.tracerProvider.Shutdown(ctx), signals.clientProvider.Shutdown(ctx))
		}, signals.violationProvider.Shutdown)
		otel.SetTracerProvider(signals.tracerProvider)
	}
	meterProvider := sdkmetric.NewMeterProvider(meterOpts...)
	otel.SetMeterProvider(meterProvider)
	shutdowns = append(shutdowns, meterProvider.Shutdown)

	return logger, clientProvider, violationProvider, newShutdown(unregister, shutdowns...), nil
}

func SetupAgentTracing(
	ctx context.Context,
	serviceName, serviceVersion string,
) (trace.TracerProvider, ShutdownFunc, error) {
	endpoint := os.Getenv(envOTLPEndpoint)
	if endpoint == "" {
		return tracenoop.NewTracerProvider(), func(context.Context) error { return nil }, nil
	}
	if err := otlp.ValidateEndpoint(endpoint); err != nil {
		return nil, nil, err
	}
	protocol, err := otlp.Parse(os.Getenv(envOTLPProtocol))
	if err != nil {
		return nil, nil, err
	}
	res := buildResource(ctx, serviceName, serviceVersion)
	exporter, err := newTraceExporter(ctx, protocol)
	if err != nil {
		return nil, nil, fmt.Errorf("creating OTLP trace exporter: %w", err)
	}
	provider := sdktrace.NewTracerProvider(
		sdktrace.WithSpanProcessor(sdktrace.NewBatchSpanProcessor(exporter)),
		sdktrace.WithResource(res),
	)
	return provider, newShutdown(nil, provider.Shutdown), nil
}

type otlpSignals struct {
	logger            otellog.Logger
	logProvider       *sdklog.LoggerProvider
	tracerProvider    *sdktrace.TracerProvider
	clientProvider    *sdktrace.TracerProvider
	violationProvider *sdktrace.TracerProvider
	metricReader      *sdkmetric.PeriodicReader
}

func setupOTLP(
	ctx context.Context,
	protocol otlp.Protocol,
	res *resource.Resource,
	producers []sdkmetric.Producer,
) (*otlpSignals, error) {
	traceExporter, err := newTraceExporter(ctx, protocol)
	if err != nil {
		return nil, fmt.Errorf("creating OTLP trace exporter: %w", err)
	}
	metricExporter, err := newMetricExporter(ctx, protocol)
	if err != nil {
		return nil, rollback(fmt.Errorf("creating OTLP metric exporter: %w", err), traceExporter.Shutdown)
	}
	logger, logProvider, err := newLogProvider(ctx, protocol, res)
	if err != nil {
		return nil, rollback(err, traceExporter.Shutdown, metricExporter.Shutdown)
	}
	violationExporter, err := newTraceExporter(ctx, protocol)
	if err != nil {
		return nil, rollback(
			fmt.Errorf("creating OTLP violation trace exporter: %w", err),
			traceExporter.Shutdown, metricExporter.Shutdown, logProvider.Shutdown,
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
	violationProvider := sdktrace.NewTracerProvider(
		sdktrace.WithSpanProcessor(sdktrace.NewBatchSpanProcessor(violationExporter)),
		sdktrace.WithResource(res),
	)
	readerOpts := make([]sdkmetric.PeriodicReaderOption, 0, len(producers))
	for _, producer := range producers {
		readerOpts = append(readerOpts, sdkmetric.WithProducer(producer))
	}
	return &otlpSignals{
		logger:            logger,
		logProvider:       logProvider,
		tracerProvider:    tracerProvider,
		clientProvider:    clientProvider,
		violationProvider: violationProvider,
		metricReader:      sdkmetric.NewPeriodicReader(metricExporter, readerOpts...),
	}, nil
}

func rollback(err error, shutdowns ...ShutdownFunc) error {
	ctx, cancel := context.WithTimeout(context.Background(), rollbackShutdownTimeout)
	defer cancel()
	return errors.Join(err, newShutdown(nil, shutdowns...)(ctx))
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

func newShutdown(unregister func(), shutdowns ...ShutdownFunc) ShutdownFunc {
	var once sync.Once
	var shutdownErr error
	done := make(chan struct{})
	return func(ctx context.Context) error {
		once.Do(func() {
			go func() {
				defer close(done)
				if unregister != nil {
					unregister()
				}
				var wg sync.WaitGroup
				errs := make([]error, len(shutdowns))
				for i, shutdown := range shutdowns {
					wg.Go(func() { errs[i] = shutdown(ctx) })
				}
				wg.Wait()
				shutdownErr = errors.Join(errs...)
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
		semconv.ServiceInstanceID(instanceID()),
	}
	if serviceVersion != "" {
		attrs = append(attrs, semconv.ServiceVersion(serviceVersion))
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
