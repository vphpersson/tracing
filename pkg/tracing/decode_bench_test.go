package tracing

import (
	"testing"

	"github.com/vphpersson/tracing/pkg/tracing_service"
)

func BenchmarkDecodeExecveRecord(b *testing.B) {
	layout := layoutOf[tracing_service.BpfExecveEvent]()
	raw := make([]byte, 1700)
	for b.Loop() {
		if _, err := decodeRecord[tracing_service.BpfExecveEvent](raw, layout, true); err != nil {
			b.Fatal(err)
		}
	}
}
