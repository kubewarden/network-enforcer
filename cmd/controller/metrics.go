package main

import (
	"context"
	"fmt"
	"strings"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	prombridge "go.opentelemetry.io/contrib/bridges/prometheus"
	"go.opentelemetry.io/otel"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/kubewarden/network-enforcer/internal/controller"
	"github.com/kubewarden/network-enforcer/internal/metrics"
	"github.com/kubewarden/network-enforcer/internal/telemetry"
	"github.com/kubewarden/network-enforcer/internal/types"
)

type classicEnforcerGatherer struct {
	prometheus.Gatherer

	otelNames map[string]bool
}

func newClassicEnforcerProducer(gatherer prometheus.Gatherer) sdkmetric.Producer {
	names := make(map[string]bool)
	for _, name := range metrics.MetricNames() {
		names[name] = true
	}
	return prombridge.NewMetricProducer(prombridge.WithGatherer(classicEnforcerGatherer{
		Gatherer:  gatherer,
		otelNames: names,
	}))
}

func (g classicEnforcerGatherer) Gather() ([]*dto.MetricFamily, error) {
	families, err := g.Gatherer.Gather()
	if err != nil {
		otel.Handle(fmt.Errorf("gathering Prometheus metrics for OTLP bridge: %w", err))
	}
	var classic []*dto.MetricFamily
	for _, family := range families {
		name := family.GetName()
		if strings.HasPrefix(name, "network_enforcer_") && !g.otelNames[name] {
			classic = append(classic, family)
		}
	}
	return classic, nil
}

func newMetricInstruments(reader client.Reader, provider types.Provider) (*metrics.Instruments, error) {
	return metrics.New(telemetry.Meter("internal/metrics"), provider, func(ctx context.Context) (int64, error) {
		return controller.CountLearnedEdges(ctx, reader, provider)
	})
}
