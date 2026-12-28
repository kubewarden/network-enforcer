package telemetry

import (
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"
)

const moduleRoot = "github.com/kubewarden/network-enforcer"

func Tracer(pkgPath string) trace.Tracer {
	return otel.Tracer(scopeName(pkgPath))
}

func TracerFor(provider trace.TracerProvider, pkgPath string) trace.Tracer {
	if provider == nil {
		return Tracer(pkgPath)
	}
	return provider.Tracer(scopeName(pkgPath))
}

func Meter(pkgPath string) metric.Meter {
	return otel.Meter(scopeName(pkgPath))
}

func scopeName(pkgPath string) string {
	if pkgPath == "" {
		return moduleRoot
	}
	return moduleRoot + "/" + pkgPath
}
