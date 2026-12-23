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

type registrationCollector struct {
	descriptor *prometheus.Desc
	collector  prometheus.Collector
}

func (c registrationCollector) Describe(descs chan<- *prometheus.Desc) {
	descs <- c.descriptor
}

func (c registrationCollector) Collect(metrics chan<- prometheus.Metric) {
	c.collector.Collect(metrics)
}

func newRegistrationCollector(collector prometheus.Collector) registrationCollector {
	return registrationCollector{
		descriptor: prometheus.NewDesc(
			"network_enforcer_otel_prometheus_exporter",
			"Registration identity for the OTel Prometheus exporter",
			nil,
			nil,
		),
		collector: collector,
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
	collector := newRegistrationCollector(capture.collector)
	if registerErr := registerer.Register(collector); registerErr != nil {
		return nil, nil, rollback(
			fmt.Errorf("creating Prometheus exporter: %w", registerErr),
			exporter.Shutdown,
		)
	}
	unregister := func() {
		registerer.Unregister(collector)
	}
	return exporter, unregister, nil
}
