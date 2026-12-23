package testutil

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/attribute"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"

	"github.com/kubewarden/network-enforcer/internal/metrics"
	"github.com/kubewarden/network-enforcer/internal/types"
)

func NewMetricInstruments(t *testing.T, provider types.Provider) (*metrics.Instruments, *sdkmetric.ManualReader) {
	t.Helper()
	reader := sdkmetric.NewManualReader()
	meterProvider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	t.Cleanup(func() { require.NoError(t, meterProvider.Shutdown(context.Background())) })
	instruments, err := metrics.New(meterProvider.Meter("test"), provider, nil)
	require.NoError(t, err)
	return instruments, reader
}

func AssertCounter(
	t *testing.T,
	reader *sdkmetric.ManualReader,
	name string,
	value int64,
	labels ...attribute.KeyValue,
) {
	t.Helper()
	var snapshot metricdata.ResourceMetrics
	require.NoError(t, reader.Collect(t.Context(), &snapshot))
	wanted := attribute.NewSet(labels...)
	for _, scope := range snapshot.ScopeMetrics {
		for _, family := range scope.Metrics {
			if family.Name == name {
				sum, ok := family.Data.(metricdata.Sum[int64])
				require.True(t, ok, "%s is %T, not an int64 sum", name, family.Data)
				for _, point := range sum.DataPoints {
					if point.Attributes.Equals(&wanted) {
						require.Equal(t, value, point.Value, "%s %v", name, labels)
						return
					}
				}
			}
		}
	}
	t.Fatalf("missing counter %s %v", name, labels)
}
