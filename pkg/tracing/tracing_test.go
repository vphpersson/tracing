package tracing

import (
	"encoding/binary"
	"slices"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/altshiftab/utils_go/pkg/schema"
	"github.com/vphpersson/tracing/pkg/tracing_service"
)

func TestGetBootTime(t *testing.T) {
	t.Parallel()

	bootTime, err := GetBootTime()
	if err != nil {
		t.Fatalf("GetBootTime returned error: %v", err)
	}
	if bootTime.IsZero() {
		t.Fatal("GetBootTime returned zero time")
	}
	if bootTime.After(time.Now()) {
		t.Fatal("boot time is in the future")
	}
}

// Successive calls resolve the same fixed instant, but from two separate pairs of clock reads,
// so they agree within read jitter rather than exactly.
func TestGetBootTimeStable(t *testing.T) {
	t.Parallel()

	const tolerance = 50 * time.Millisecond

	first, err := GetBootTime()
	if err != nil {
		t.Fatalf("GetBootTime returned error: %v", err)
	}

	time.Sleep(10 * time.Millisecond)

	second, err := GetBootTime()
	if err != nil {
		t.Fatalf("GetBootTime returned error: %v", err)
	}

	if delta := second.Sub(first); delta > tolerance || delta < -tolerance {
		t.Fatalf("GetBootTime moved by %v between calls, tolerance %v", delta, tolerance)
	}
}

// GetBootTime must re-read the clock on every call. A memoised anchor silently absorbs any
// wall-clock step taken after the first call (an NTP correction on a host that booted with a bad
// clock) and skews every event by that step for the life of the process.
func TestGetBootTimeNotMemoised(t *testing.T) {
	t.Parallel()

	const calls = 2000

	seen := make(map[int64]struct{}, calls)
	for range calls {
		bootTime, err := GetBootTime()
		if err != nil {
			t.Fatalf("GetBootTime returned error: %v", err)
		}
		seen[bootTime.UnixNano()] = struct{}{}
	}

	if len(seen) == 1 {
		t.Fatalf("GetBootTime returned one identical value across %d calls; the clock is not being re-read", calls)
	}
}

func TestConvertEbpfTimestamp(t *testing.T) {
	t.Parallel()

	bootTime := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	// 1 second in nanoseconds
	ts := uint64(1_000_000_000)
	result := ConvertEbpfTimestamp(ts, bootTime)
	expected := bootTime.Add(time.Second)
	if !result.Equal(expected) {
		t.Fatalf("expected %v, got %v", expected, result)
	}
}

func TestConvertEbpfTimestampToIso8601(t *testing.T) {
	t.Parallel()

	bootTime := time.Date(2025, 6, 15, 12, 0, 0, 0, time.UTC)
	ts := uint64(500_000_000) // 0.5 seconds
	result := ConvertEbpfTimestampToIso8601(ts, bootTime)
	expected := "2025-06-15T12:00:00.5Z"
	if result != expected {
		t.Fatalf("expected %q, got %q", expected, result)
	}
}

func TestConvertEbpfTimestampToIso8601Zero(t *testing.T) {
	t.Parallel()

	bootTime := time.Date(2025, 3, 10, 8, 30, 0, 0, time.UTC)
	result := ConvertEbpfTimestampToIso8601(0, bootTime)
	expected := "2025-03-10T08:30:00Z"
	if result != expected {
		t.Fatalf("expected %q, got %q", expected, result)
	}
}

func TestIpAddressFromEbpfIPv4(t *testing.T) {
	t.Parallel()

	var addr [16]byte
	addr[0] = 192
	addr[1] = 168
	addr[2] = 1
	addr[3] = 100
	result := IpAddressFromEbpf(addr, syscall.AF_INET)
	expected := "192.168.1.100"
	if result != expected {
		t.Fatalf("expected %q, got %q", expected, result)
	}
}

func TestIpAddressFromEbpfIPv6(t *testing.T) {
	t.Parallel()

	var addr [16]byte
	// ::1 (loopback)
	addr[15] = 1
	result := IpAddressFromEbpf(addr, syscall.AF_INET6)
	expected := "::1"
	if result != expected {
		t.Fatalf("expected %q, got %q", expected, result)
	}
}

func TestIpAddressFromEbpfUnknownFamily(t *testing.T) {
	t.Parallel()

	var addr [16]byte
	result := IpAddressFromEbpf(addr, 9999)
	if result != "" {
		t.Fatalf("expected empty string, got %q", result)
	}
}

func TestEnrichWithSourceUserNilBase(t *testing.T) {
	t.Parallel()

	EnrichWithSourceUser(nil, 1000) // should not panic
}

func TestEnrichWithSourceUser(t *testing.T) {
	t.Parallel()

	base := &schema.Base{}
	EnrichWithSourceUser(base, 1000)

	if base.Source == nil {
		t.Fatal("Source is nil")
	}
	if base.Source.User == nil {
		t.Fatal("Source.User is nil")
	}
	if base.Source.User.Id != "1000" {
		t.Fatalf("expected user id %q, got %q", "1000", base.Source.User.Id)
	}
}

func TestEnrichWithSourceUserExistingSource(t *testing.T) {
	t.Parallel()

	base := &schema.Base{Source: &schema.Target{Ip: "10.0.0.1"}}
	EnrichWithSourceUser(base, 500)

	if base.Source.Ip != "10.0.0.1" {
		t.Fatal("existing Source.Ip was overwritten")
	}
	if base.Source.User == nil || base.Source.User.Id != "500" {
		t.Fatal("user not set correctly")
	}
}

func TestEnrichWithConnectionInformationNilBase(t *testing.T) {
	t.Parallel()

	var src, dst [16]byte
	EnrichWithConnectionInformation(nil, src, 80, dst, 443, syscall.AF_INET) // should not panic
}

func TestEnrichWithConnectionInformationIPv4(t *testing.T) {
	t.Parallel()

	base := &schema.Base{}
	var src, dst [16]byte
	src[0], src[1], src[2], src[3] = 10, 0, 0, 1
	dst[0], dst[1], dst[2], dst[3] = 10, 0, 0, 2

	EnrichWithConnectionInformation(base, src, 12345, dst, 80, syscall.AF_INET)

	if base.Source == nil {
		t.Fatal("Source is nil")
	}
	if base.Source.Ip != "10.0.0.1" {
		t.Fatalf("expected source ip %q, got %q", "10.0.0.1", base.Source.Ip)
	}
	if base.Source.Port != 12345 {
		t.Fatalf("expected source port 12345, got %d", base.Source.Port)
	}
	if base.Destination == nil {
		t.Fatal("Destination is nil")
	}
	if base.Destination.Ip != "10.0.0.2" {
		t.Fatalf("expected destination ip %q, got %q", "10.0.0.2", base.Destination.Ip)
	}
	if base.Destination.Port != 80 {
		t.Fatalf("expected destination port 80, got %d", base.Destination.Port)
	}
	if base.Network == nil {
		t.Fatal("Network is nil")
	}
	if base.Network.Type != "ipv4" {
		t.Fatalf("expected network type %q, got %q", "ipv4", base.Network.Type)
	}
}

func TestEnrichWithConnectionInformationIPv6(t *testing.T) {
	t.Parallel()

	base := &schema.Base{}
	var src, dst [16]byte
	src[15] = 1 // ::1
	dst[15] = 2 // ::2

	EnrichWithConnectionInformation(base, src, 8080, dst, 443, syscall.AF_INET6)

	if base.Source.Ip != "::1" {
		t.Fatalf("expected source ip %q, got %q", "::1", base.Source.Ip)
	}
	if base.Destination.Ip != "::2" {
		t.Fatalf("expected destination ip %q, got %q", "::2", base.Destination.Ip)
	}
	if base.Network.Type != "ipv6" {
		t.Fatalf("expected network type %q, got %q", "ipv6", base.Network.Type)
	}
}

func TestEnrichWithConnectionInformationUnknownFamily(t *testing.T) {
	t.Parallel()

	base := &schema.Base{}
	var src, dst [16]byte
	EnrichWithConnectionInformation(base, src, 80, dst, 443, 9999)

	if base.Network != nil {
		t.Fatal("Network should be nil for unknown address family")
	}
}

func TestEnrichWithConnectionInformationTransportNilBase(t *testing.T) {
	t.Parallel()

	var src, dst [16]byte
	EnrichWithConnectionInformationTransport(nil, src, 80, dst, 443, syscall.AF_INET, 6) // should not panic
}

func TestEnrichWithConnectionInformationTransportTCP(t *testing.T) {
	t.Parallel()

	base := &schema.Base{}
	var src, dst [16]byte
	src[0], src[1], src[2], src[3] = 10, 0, 0, 1
	dst[0], dst[1], dst[2], dst[3] = 10, 0, 0, 2

	EnrichWithConnectionInformationTransport(base, src, 12345, dst, 80, syscall.AF_INET, 6)

	if base.Network == nil {
		t.Fatal("Network is nil")
	}
	if base.Network.IanaNumber != "6" {
		t.Fatalf("expected iana number %q, got %q", "6", base.Network.IanaNumber)
	}
	if base.Network.Transport != "tcp" {
		t.Fatalf("expected transport %q, got %q", "tcp", base.Network.Transport)
	}
	if base.Network.Type != "ipv4" {
		t.Fatalf("expected network type %q, got %q", "ipv4", base.Network.Type)
	}
}

func TestEnrichWithConnectionInformationTransportUDP(t *testing.T) {
	t.Parallel()

	base := &schema.Base{}
	var src, dst [16]byte

	EnrichWithConnectionInformationTransport(base, src, 0, dst, 0, syscall.AF_INET, 17)

	if base.Network.Transport != "udp" {
		t.Fatalf("expected transport %q, got %q", "udp", base.Network.Transport)
	}
}

func TestEnrichWithConnectionInformationTransportZero(t *testing.T) {
	t.Parallel()

	base := &schema.Base{}
	var src, dst [16]byte

	EnrichWithConnectionInformationTransport(base, src, 80, dst, 443, syscall.AF_INET, 0)

	if base.Network == nil {
		t.Fatal("Network should be set by connection enrichment")
	}
	if base.Network.IanaNumber != "" {
		t.Fatalf("expected empty iana number, got %q", base.Network.IanaNumber)
	}
	if base.Network.Transport != "" {
		t.Fatalf("expected empty transport, got %q", base.Network.Transport)
	}
}

func TestEnrichWithConnectionInformationTransportUnknownProtocol(t *testing.T) {
	t.Parallel()

	base := &schema.Base{}
	var src, dst [16]byte

	EnrichWithConnectionInformationTransport(base, src, 0, dst, 0, syscall.AF_INET, 255)

	if base.Network.IanaNumber != "255" {
		t.Fatalf("expected iana number %q, got %q", "255", base.Network.IanaNumber)
	}
	if base.Network.Transport != "" {
		t.Fatalf("expected empty transport for unknown protocol, got %q", base.Network.Transport)
	}
}

func TestEnrichWithProcessInformationNilBase(t *testing.T) {
	t.Parallel()

	var title [16]byte
	EnrichWithProcessInformation(nil, 1, title, 0, 1000, 1000) // should not panic
}

func TestEnrichWithProcessInformation(t *testing.T) {
	t.Parallel()

	base := &schema.Base{}
	var title [16]byte
	copy(title[:], "myprocess")

	EnrichWithProcessInformation(base, 42, title, 1, 1000, 1001)

	if base.Process == nil {
		t.Fatal("Process is nil")
	}
	if base.Process.Pid != 42 {
		t.Fatalf("expected pid 42, got %d", base.Process.Pid)
	}
	if base.Process.Title != "myprocess" {
		t.Fatalf("expected title %q, got %q", "myprocess", base.Process.Title)
	}
	if base.Process.User == nil || base.Process.User.Id != "1000" {
		t.Fatalf("expected user id %q, got %v", "1000", base.Process.User)
	}
	if base.Process.Group == nil || base.Process.Group.Id != "1001" {
		t.Fatalf("expected group id %q, got %v", "1001", base.Process.Group)
	}
	if base.Process.Parent == nil || base.Process.Parent.Pid != 1 {
		t.Fatalf("expected parent pid 1, got %v", base.Process.Parent)
	}
}

func TestEnrichWithProcessInformationTitleNullTrimmed(t *testing.T) {
	t.Parallel()

	base := &schema.Base{}
	var title [16]byte
	copy(title[:], "cat") // remaining bytes are 0x00

	EnrichWithProcessInformation(base, 1, title, 0, 0, 0)

	if base.Process.Title != "cat" {
		t.Fatalf("expected title %q, got %q", "cat", base.Process.Title)
	}
}

func TestDecodeRecord(t *testing.T) {
	t.Parallel()

	// copyable is read by copying; decoded, whose bool is not plain data, field by field. Both lay out as a uint32
	// count and eight bytes.
	type copyable struct {
		Size uint32
		Tail [8]uint8
	}
	type decoded struct {
		Size uint32
		Tail [7]uint8
		Flag bool
	}

	full := make([]byte, 12)
	binary.NativeEndian.PutUint32(full, 3)
	copy(full[4:], "abc")
	full[11] = 1

	testCases := []struct {
		name    string
		raw     []byte
		prefix  bool
		want    copyable
		wantErr bool
	}{
		{name: "whole record", raw: full, want: copyable{Size: 3, Tail: [8]uint8{'a', 'b', 'c', 0, 0, 0, 0, 1}}},
		{name: "whole record, prefix", raw: full, prefix: true, want: copyable{Size: 3, Tail: [8]uint8{'a', 'b', 'c', 0, 0, 0, 0, 1}}},
		{name: "short record, prefix: the rest reads as zero", raw: full[:7], prefix: true, want: copyable{Size: 3, Tail: [8]uint8{'a', 'b', 'c'}}},
		{name: "short record without prefix is an error", raw: full[:7], wantErr: true},
		{name: "empty record, prefix", raw: nil, prefix: true, want: copyable{}},
		{name: "a longer record is read as far as the type goes", raw: append(slices.Clone(full), 9, 9), want: copyable{Size: 3, Tail: [8]uint8{'a', 'b', 'c', 0, 0, 0, 0, 1}}},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			raw := slices.Clone(testCase.raw)

			copied, copyErr := decodeRecord[copyable](raw, layoutOf[copyable](), testCase.prefix)
			fieldwise, fieldErr := decodeRecord[decoded](raw, layoutOf[decoded](), testCase.prefix)
			if testCase.wantErr {
				if copyErr == nil || fieldErr == nil {
					t.Fatalf("errors %v and %v, want both", copyErr, fieldErr)
				}
				return
			}
			if copyErr != nil || fieldErr != nil {
				t.Fatalf("errors %v and %v", copyErr, fieldErr)
			}

			if *copied != testCase.want {
				t.Errorf("copied %+v, want %+v", *copied, testCase.want)
			}
			wantDecoded := decoded{Size: testCase.want.Size, Flag: testCase.want.Tail[7] != 0}
			copy(wantDecoded.Tail[:], testCase.want.Tail[:7])
			if *fieldwise != wantDecoded {
				t.Errorf("decoded %+v, want %+v", *fieldwise, wantDecoded)
			}
			if !slices.Equal(raw, testCase.raw) {
				t.Errorf("the record was changed: %v, was %v", raw, testCase.raw)
			}
		})
	}
}

func TestLayoutOf(t *testing.T) {
	t.Parallel()

	type withBool struct{ Flag bool }
	type withPointer struct{ Next *uint32 }
	type withPadding struct {
		Small uint8
		Large uint64
	}

	testCases := []struct {
		name         string
		layout       recordLayout
		wantSize     int
		wantCopyable bool
	}{
		{name: "an execve event is copied", layout: layoutOf[tracing_service.BpfExecveEvent](), wantSize: int(unsafe.Sizeof(tracing_service.BpfExecveEvent{})), wantCopyable: true},
		{name: "integers and arrays", layout: layoutOf[struct {
			A uint32
			B [4]int16
		}](), wantSize: 12, wantCopyable: true},
		{name: "a bool is decoded", layout: layoutOf[withBool](), wantSize: 1, wantCopyable: false},
		{name: "a pointer is not fixed size", layout: layoutOf[withPointer](), wantSize: -1, wantCopyable: false},
		{name: "implicit padding is decoded", layout: layoutOf[withPadding](), wantSize: 9, wantCopyable: false},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			if testCase.layout.size != testCase.wantSize || testCase.layout.copyable != testCase.wantCopyable {
				t.Errorf("%+v, want size %d, copyable %v", testCase.layout, testCase.wantSize, testCase.wantCopyable)
			}
		})
	}
}
