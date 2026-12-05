package tracing

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"reflect"
	"strconv"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	altshiftContext "github.com/altshiftab/utils_go/pkg/context"
	altshiftErrors "github.com/altshiftab/utils_go/pkg/errors"
	"github.com/altshiftab/utils_go/pkg/errors/types/empty_error"
	"github.com/altshiftab/utils_go/pkg/errors/types/nil_error"
	"github.com/altshiftab/utils_go/pkg/schema"
	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"golang.org/x/sys/unix"
)

var ianaProtocolNumberToText = map[string]string{
	"1":   "icmp",
	"2":   "igmp",
	"6":   "tcp",
	"17":  "udp",
	"47":  "gre",
	"50":  "esp",
	"51":  "ah",
	"88":  "eigrp",
	"89":  "ospf",
	"115": "l2tp",
}

// GetBootTime is deliberately not memoised: the wall clock can be stepped after start (NTP
// correction on a host that booted with a bad clock), which would leave a cached anchor skewed
// by the step for the life of the process.
func GetBootTime() (time.Time, error) {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts); err != nil {
		return time.Time{}, altshiftErrors.NewWithTrace(fmt.Errorf("clock gettime: %w", err))
	}

	return time.Now().Add(-time.Duration(ts.Nano()) * time.Nanosecond), nil
}

func ConvertEbpfTimestamp(timestamp uint64, bootTime time.Time) time.Time {
	return bootTime.Add(time.Duration(ClampInt64(timestamp)) * time.Nanosecond)
}

func ConvertEbpfTimestampToIso8601(timestamp uint64, bootTime time.Time) string {
	return ConvertEbpfTimestamp(timestamp, bootTime).UTC().Format("2006-01-02T15:04:05.999999999Z")
}

// RunMapReceiver decodes each record of a ring buffer concurrently and runs callback on it, in no particular order.
func RunMapReceiver[T any](ctx context.Context, ebpfMap *ebpf.Map, callback func(*T)) error {
	return runMapReceiver(ctx, ebpfMap, callback, receiverOptions{})
}

// RunOrderedMapReceiver is RunMapReceiver with the callbacks run one at a time, in the order the records were read.
func RunOrderedMapReceiver[T any](ctx context.Context, ebpfMap *ebpf.Map, callback func(*T)) error {
	return runMapReceiver(ctx, ebpfMap, callback, receiverOptions{ordered: true})
}

// receiverOptions are how a receiver treats the records it reads.
type receiverOptions struct {
	// ordered runs the callbacks one at a time, in the order the records were read.
	ordered bool
	// prefix accepts a record shorter than its type: the eBPF side submits only the bytes in use of an event that
	// ends in a variable-length tail. The bytes left out read as zero.
	prefix bool
}

// recordLayout is how the records of a type are read.
type recordLayout struct {
	// size is the size of a whole record.
	size int
	// copyable is set when a record is the memory image of the type, which a type bpf2go generates is: integers and
	// arrays of them in the C layout, in native byte order. Such a record is copied in rather than decoded field by
	// field, which costs a ~35 KB execve event ~150 µs.
	copyable bool
}

func layoutOf[T any]() recordLayout {
	var zero T
	size := binary.Size(&zero)
	return recordLayout{
		size:     size,
		copyable: size > 0 && uintptr(size) == unsafe.Sizeof(zero) && plainData(reflect.TypeFor[T]()),
	}
}

// plainData reports whether every value of t is valid for any bytes: integers, floats, and arrays and structs of
// them. Not a bool, whose only valid bytes are 0 and 1, nor anything holding a pointer.
func plainData(t reflect.Type) bool {
	switch t.Kind() {
	case reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64,
		reflect.Float32, reflect.Float64:
		return true
	case reflect.Array:
		return plainData(t.Elem())
	case reflect.Struct:
		for field := range t.Fields() {
			if !plainData(field.Type) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

// decodeRecord reads a record into a T. A record shorter than T is read only with prefix, as if padded with zeros.
func decodeRecord[T any](raw []byte, layout recordLayout, prefix bool) (*T, error) {
	if len(raw) < layout.size && !prefix {
		return nil, io.ErrUnexpectedEOF
	}

	var event T
	if layout.copyable {
		copy(unsafe.Slice((*byte)(unsafe.Pointer(&event)), layout.size), raw)
		return &event, nil
	}

	if len(raw) < layout.size {
		padded := make([]byte, layout.size)
		copy(padded, raw)
		raw = padded
	}
	if err := binary.Read(bytes.NewReader(raw), binary.NativeEndian, &event); err != nil {
		return nil, err
	}
	return &event, nil
}

func runMapReceiver[T any](ctx context.Context, ebpfMap *ebpf.Map, callback func(*T), options receiverOptions) error {
	if ebpfMap == nil {
		return nil_error.New("ebpf map")
	}

	ringbufReader, err := ringbuf.NewReader(ebpfMap)
	if err != nil {
		return altshiftErrors.NewWithTrace(fmt.Errorf("ringbuf new reader: %w", err))
	}

	var closedByContext atomic.Bool

	defer func() {
		if closedByContext.Load() {
			return
		}
		if err := ringbufReader.Close(); err != nil {
			slog.WarnContext(
				altshiftContext.WithError(
					ctx,
					altshiftErrors.NewWithTrace(
						fmt.Errorf("ringbuf reader close: %w", err),
						ringbufReader,
					),
				),
				"An error occurred when closing a ringbuf reader.",
			)
		}
	}()

	go func() {
		<-ctx.Done()
		closedByContext.Store(true)
		ringbufReader.Close()
	}()

	var delivery *orderedDelivery[T]
	if options.ordered {
		delivery = newOrderedDelivery(callback)
	}
	layout := layoutOf[T]()

	for seq := uint64(0); ; seq++ {
		record, err := ringbufReader.Read()
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) {
				return nil
			}

			return altshiftErrors.NewWithTrace(fmt.Errorf("ringbuf read: %w", err), ringbufReader)
		}

		if callback != nil {
			go func() {
				event, err := decodeRecord[T](record.RawSample, layout, options.prefix)
				if err != nil {
					slog.ErrorContext(
						altshiftContext.WithError(
							ctx,
							altshiftErrors.NewWithTrace(
								fmt.Errorf("binary read: %w", err),
								record.RawSample,
							),
						),
						"An error occurred when parsing a record.",
					)
					if delivery != nil {
						delivery.deliver(seq, nil)
					}
					return
				}

				if delivery != nil {
					delivery.deliver(seq, event)
					return
				}
				callback(event)
			}()
		}
	}
}

func RunTracingMapReceiver[T any](ctx context.Context, program *ebpf.Program, ebpfMap *ebpf.Map, callback func(*T)) error {
	if program == nil {
		return nil
	}

	if ebpfMap == nil {
		return nil_error.New("ebpf map")
	}

	tracingLink, err := link.AttachTracing(link.TracingOptions{Program: program})
	if err != nil {
		return altshiftErrors.NewWithTrace(fmt.Errorf("link attach tracing: %w", err))
	}
	defer func() {
		if err := tracingLink.Close(); err != nil {
			slog.WarnContext(
				altshiftContext.WithError(
					ctx,
					altshiftErrors.NewWithTrace(
						fmt.Errorf("tracing link close: %w", err),
						tracingLink,
					),
				),
				"An error occurred when closing a tracing link.",
			)
		}
	}()

	if err = RunMapReceiver(ctx, ebpfMap, callback); err != nil {
		return fmt.Errorf("run map receiver: %w", err)
	}

	return nil
}

func RunTracepointMapReceiver[T any](
	ctx context.Context,
	program *ebpf.Program,
	group string,
	name string,
	ebpfMap *ebpf.Map,
	callback func(*T),
) error {
	return runTracepointMapReceiver(ctx, program, group, name, ebpfMap, callback, receiverOptions{})
}

// RunTracepointOrderedMapReceiver is RunTracepointMapReceiver with the callbacks run in the order the records were
// read (see RunOrderedMapReceiver).
func RunTracepointOrderedMapReceiver[T any](
	ctx context.Context,
	program *ebpf.Program,
	group string,
	name string,
	ebpfMap *ebpf.Map,
	callback func(*T),
) error {
	return runTracepointMapReceiver(ctx, program, group, name, ebpfMap, callback, receiverOptions{ordered: true})
}

// RunTracepointOrderedPrefixMapReceiver is RunTracepointOrderedMapReceiver for records that may be shorter than T:
// the eBPF side submits only the bytes in use of an event that ends in a variable-length tail, and the bytes left
// out read as zero.
func RunTracepointOrderedPrefixMapReceiver[T any](
	ctx context.Context,
	program *ebpf.Program,
	group string,
	name string,
	ebpfMap *ebpf.Map,
	callback func(*T),
) error {
	return runTracepointMapReceiver(
		ctx,
		program,
		group,
		name,
		ebpfMap,
		callback,
		receiverOptions{ordered: true, prefix: true},
	)
}

func runTracepointMapReceiver[T any](
	ctx context.Context,
	program *ebpf.Program,
	group string,
	name string,
	ebpfMap *ebpf.Map,
	callback func(*T),
	options receiverOptions,
) error {
	if program == nil {
		return nil
	}

	if group == "" {
		return empty_error.New("group")
	}

	if name == "" {
		return empty_error.New("name")
	}

	if ebpfMap == nil {
		return nil_error.New("ebpf map")
	}

	tracepointLink, err := link.Tracepoint(group, name, program, nil)
	if err != nil {
		return altshiftErrors.NewWithTrace(fmt.Errorf("link tracepoint: %w", err))
	}
	defer func() {
		if err := tracepointLink.Close(); err != nil {
			slog.WarnContext(
				altshiftContext.WithError(
					ctx,
					altshiftErrors.NewWithTrace(
						fmt.Errorf("tracepoint link close: %w", err),
						tracepointLink,
					),
				),
				"An error occurred when closing a tracepoint link.",
			)
		}
	}()

	if err = runMapReceiver(ctx, ebpfMap, callback, options); err != nil {
		return fmt.Errorf("run map receiver: %w", err)
	}

	return nil
}

func IpAddressFromEbpf(ipAddress [16]byte, addressFamily uint16) string {
	switch addressFamily {
	case syscall.AF_INET:
		return net.IPv4(ipAddress[0], ipAddress[1], ipAddress[2], ipAddress[3]).String()
	case syscall.AF_INET6:
		return net.IP(ipAddress[:]).String()
	}

	return ""
}

func EnrichWithSourceUser(base *schema.Base, userId uint32) {
	if base == nil {
		return
	}

	ecsSource := base.Source
	if ecsSource == nil {
		ecsSource = &schema.Target{}
		base.Source = ecsSource
	}

	ecsSourceUser := ecsSource.User
	if ecsSourceUser == nil {
		ecsSourceUser = &schema.User{}
		ecsSource.User = ecsSourceUser
	}
	ecsSourceUser.Id = strconv.Itoa(int(userId))
}

func EnrichWithConnectionInformation(
	base *schema.Base,
	sourceIp [16]byte,
	sourcePort uint16,
	destinationIp [16]byte,
	destinationPort uint16,
	addressFamily uint16,
) {
	if base == nil {
		return
	}

	ecsSource := base.Source
	if ecsSource == nil {
		ecsSource = &schema.Target{}
		base.Source = ecsSource
	}
	ecsSource.Ip = IpAddressFromEbpf(sourceIp, addressFamily)
	ecsSource.Port = int(sourcePort)

	ecsDestination := base.Destination
	if ecsDestination == nil {
		ecsDestination = &schema.Target{}
		base.Destination = ecsDestination
	}
	ecsDestination.Ip = IpAddressFromEbpf(destinationIp, addressFamily)
	ecsDestination.Port = int(destinationPort)

	if addressFamily == syscall.AF_INET || addressFamily == syscall.AF_INET6 {
		ecsNetwork := base.Network
		if ecsNetwork == nil {
			ecsNetwork = &schema.Network{}
			base.Network = ecsNetwork
		}

		switch addressFamily {
		case syscall.AF_INET:
			ecsNetwork.Type = "ipv4"
		case syscall.AF_INET6:
			ecsNetwork.Type = "ipv6"
		}
	}
}

func EnrichWithConnectionInformationTransport(
	base *schema.Base,
	sourceIp [16]byte,
	sourcePort uint16,
	destinationIp [16]byte,
	destinationPort uint16,
	addressFamily uint16,
	transportNumber uint8,
) {
	if base == nil {
		return
	}

	EnrichWithConnectionInformation(base, sourceIp, sourcePort, destinationIp, destinationPort, addressFamily)

	if transportNumber == 0 {
		return
	}

	ecsNetwork := base.Network
	if ecsNetwork == nil {
		ecsNetwork = &schema.Network{}
		base.Network = ecsNetwork
	}

	transportNumberString := strconv.Itoa(int(transportNumber))

	ecsNetwork.IanaNumber = transportNumberString
	ecsNetwork.Transport = ianaProtocolNumberToText[transportNumberString]
}

func EnrichWithProcessInformation(
	base *schema.Base,
	processId uint32,
	processTitle [16]byte,
	parentProcessId uint32,
	userId uint32,
	groupId uint32,
) {
	if base == nil {
		return
	}

	ecsProcess := base.Process
	if ecsProcess == nil {
		ecsProcess = &schema.Process{}
		base.Process = ecsProcess
	}

	ecsProcess.Pid = int(processId)
	ecsProcess.Title = string(bytes.TrimRight(processTitle[:], "\x00"))

	ecsProcessUser := ecsProcess.User
	if ecsProcessUser == nil {
		ecsProcessUser = &schema.User{}
		ecsProcess.User = ecsProcessUser
	}

	ecsProcessUser.Id = strconv.Itoa(int(userId))

	ecsProcessGroup := ecsProcess.Group
	if ecsProcessGroup == nil {
		ecsProcessGroup = &schema.Group{}
		ecsProcess.Group = ecsProcessGroup
	}

	ecsProcessGroup.Id = strconv.Itoa(int(groupId))

	ecsProcessParent := ecsProcess.Parent
	if ecsProcessParent == nil {
		ecsProcessParent = &schema.Process{}
		ecsProcess.Parent = ecsProcessParent
	}

	ecsProcessParent.Pid = int(parentProcessId)
}
