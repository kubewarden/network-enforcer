package telemetry

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestScopeName(t *testing.T) {
	require.Equal(t, "github.com/kubewarden/network-enforcer", scopeName(""))
	require.Equal(t, "github.com/kubewarden/network-enforcer/internal/test", scopeName("internal/test"))
	require.NotNil(t, Tracer(""))
	require.NotNil(t, Tracer("internal/test"))
	require.NotNil(t, TracerFor(nil, "internal/test"))
	require.NotNil(t, Meter(""))
	require.NotNil(t, Meter("internal/test"))
}
