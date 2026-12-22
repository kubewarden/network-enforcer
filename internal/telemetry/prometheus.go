package telemetry

import (
	"errors"
	"fmt"

	"github.com/prometheus/client_golang/prometheus"
	otelprometheus "go.opentelemetry.io/otel/exporters/prometheus"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
)

func WithPrometheusRegisterer(registerer prometheus.Registerer) Option {
	return func(config *setupConfig) {
		if registerer != nil {
			config.prometheusRegisterer = registerer
		}
	}
}

type capturingRegisterer struct {
	collector prometheus.Collector
}

func (r *capturingRegisterer) Register(collector prometheus.Collector) error {
	r.collector = collector
	return nil
}

func (r *capturingRegisterer) MustRegister(collectors ...prometheus.Collector) {
	for _, collector := range collectors {
		_ = r.Register(collector)
	}
}

func (r *capturingRegisterer) Unregister(prometheus.Collector) bool {
	return false
}

type registrationMarker struct {
	descriptor *prometheus.Desc
}

func (m registrationMarker) Describe(descs chan<- *prometheus.Desc) {
	descs <- m.descriptor
}

func (registrationMarker) Collect(chan<- prometheus.Metric) {}

func newRegistrationMarker() registrationMarker {
	return registrationMarker{
		descriptor: prometheus.NewDesc(
			"network_enforcer_otel_prometheus_exporter",
			"Registration identity for the OTel Prometheus exporter",
			nil,
			nil,
		),
	}
}

func newPrometheusReader(registerer prometheus.Registerer) (sdkmetric.Reader, func(), error) {
	capture := &capturingRegisterer{}
	exporter, err := otelprometheus.New(
		otelprometheus.WithRegisterer(capture),
		otelprometheus.WithoutTargetInfo(),
		otelprometheus.WithoutScopeInfo(),
	)
	if err != nil {
		return nil, nil, fmt.Errorf("creating Prometheus exporter: %w", err)
	}
	if capture.collector == nil {
		return nil, nil, rollback(
			errors.New("creating Prometheus exporter: collector was not registered"),
			exporter.Shutdown,
		)
	}
	marker := newRegistrationMarker()
	if registerErr := registerer.Register(marker); registerErr != nil {
		return nil, nil, rollback(
			fmt.Errorf("creating Prometheus exporter: %w", registerErr),
			exporter.Shutdown,
		)
	}
	if registerErr := registerer.Register(capture.collector); registerErr != nil {
		registerer.Unregister(marker)
		return nil, nil, rollback(
			fmt.Errorf("creating Prometheus exporter: %w", registerErr),
			exporter.Shutdown,
		)
	}
	unregister := func() {
		registerer.Unregister(capture.collector)
		registerer.Unregister(marker)
	}
	return exporter, unregister, nil
}
