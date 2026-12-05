package execve

import (
	"bytes"
	"context"
	"fmt"
	altshiftContext "github.com/altshiftab/utils_go/pkg/context"
	altshiftErrors "github.com/altshiftab/utils_go/pkg/errors"
	"github.com/altshiftab/utils_go/pkg/errors/types/nil_error"
	"github.com/altshiftab/utils_go/pkg/schema"
	altshiftStrings "github.com/altshiftab/utils_go/pkg/strings"
	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/vphpersson/tracing/pkg/tracing"
	"github.com/vphpersson/tracing/pkg/tracing_service"
	"iter"
	"log/slog"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

// execveatVariant marks an event of an execveat call, which runs a file by descriptor as well as by path.
const execveatVariant = 1

// syscallsGroup is the tracepoint group of the system calls' entries and exits.
const syscallsGroup = "syscalls"

// maxInterpreterArgs is how many arguments an interpreter handler puts before the path: the interpreter, and
// optionally the one argument a #! line or a binfmt_misc entry gives it.
const maxInterpreterArgs = 2

func EnrichWithExecveEvent(base *schema.Base, event *tracing_service.BpfExecveEvent) error {
	if base == nil {
		return nil
	}

	if event == nil {
		return nil
	}

	bootTime, err := tracing.GetBootTime()
	if err != nil {
		return fmt.Errorf("get boot time: %w", err)
	}

	base.Timestamp = tracing.ConvertEbpfTimestampToIso8601(event.TimestampNs, bootTime)

	tracing.EnrichWithProcessInformation(
		base,
		event.ProcessId,
		event.ProcessTitle,
		event.ParentProcessId,
		event.UserId,
		event.GroupId,
	)

	path := cString(event.Filename[:])
	executable := path
	// A path through one of the kernel's links says which descriptor or process the program was reached through, not
	// what it was: an exec by descriptor alone, whose path the kernel gives as /dev/fd/<fd>, systemd starting its
	// executor from /proc/self/fd/<fd>, a program re-executing itself as /proc/self/exe. The name of the file says.
	if isLinkPath(path) {
		if name := cString(event.ExeName[:]); name != "" {
			executable = name
		}
	}

	argvStrings := commandOf(event, path, executable)

	ecsProcess := base.Process
	if ecsProcess == nil {
		ecsProcess = &schema.Process{}
		base.Process = ecsProcess
	}

	// process.title from bpf_get_current_comm is the pre-exec comm, which
	// is the parent's title, not the new process's.
	parentTitle := ecsProcess.Title
	ecsProcess.Title = ""

	ecsProcess.Args = argvStrings
	ecsProcess.ArgsCount = len(argvStrings)
	ecsProcess.CommandLine = altshiftStrings.ShellJoin(argvStrings)
	ecsProcess.Executable = executable
	if executable != "" {
		ecsProcess.Name = filepath.Base(executable)
	}
	ecsProcess.Thread = &schema.ProcessThread{Id: int(event.ThreadId)}

	if event.SyscallVariant == execveatVariant && base.Event != nil {
		base.Event.Action = "execveat"
		base.Event.Reason = "An execveat call was made."
	}

	ecsProcessParent := ecsProcess.Parent
	if ecsProcessParent == nil {
		ecsProcessParent = &schema.Process{}
		ecsProcess.Parent = ecsProcessParent
	}

	ecsProcessParent.Title = parentTitle

	parentExeName := string(bytes.TrimRight(event.ParentExecutableName[:], "\x00"))
	if parentExeName != "" {
		ecsProcessParent.Name = parentExeName
	}

	parentCmdlineRaw := bytes.TrimRight(event.ParentCommandLine[:], "\x00")
	if len(parentCmdlineRaw) > 0 {
		parentCommandLine := string(bytes.ReplaceAll(parentCmdlineRaw, []byte{0}, []byte{' '}))
		ecsProcessParent.CommandLine = parentCommandLine

		if ecsProcessParent.Executable == "" {
			if idx := bytes.IndexByte(parentCmdlineRaw, 0); idx > 0 {
				ecsProcessParent.Executable = string(parentCmdlineRaw[:idx])
			} else {
				ecsProcessParent.Executable = string(parentCmdlineRaw)
			}
			ecsProcessParent.Name = filepath.Base(ecsProcessParent.Executable)
		}
	}

	parentExe := ecsProcessParent.Executable
	if parentExe == "" {
		parentExe = ecsProcessParent.Name
	}
	if parentExe == "" {
		parentExe = ecsProcessParent.Title
	}

	base.Message = fmt.Sprintf("execve: %s -> %s", parentExe, ecsProcess.Executable)

	return nil
}

// cString is the string a NUL ends in a fixed-width field. Bytes after the NUL are not part of it: a field the
// kernel's copy overwrote in place keeps the tail of what was there before.
func cString(field []byte) string {
	if index := bytes.IndexByte(field, 0); index >= 0 {
		field = field[:index]
	}
	return string(field)
}

// isLinkPath reports whether path reaches a program only through one of the kernel's links: /dev/fd/<fd>, and
// /proc/<pid>/fd/<fd> and /proc/<pid>/exe with <pid> a number, self or thread-self. A path that goes on past the
// link (/dev/fd/<fd>/job.sh, relative to a directory descriptor) names its file itself.
func isLinkPath(path string) bool {
	if number, found := strings.CutPrefix(path, "/dev/fd/"); found {
		return isNumber(number)
	}

	rest, found := strings.CutPrefix(path, "/proc/")
	if !found {
		return false
	}
	process, rest, found := strings.Cut(rest, "/")
	if !found || (process != "self" && process != "thread-self" && !isNumber(process)) {
		return false
	}
	if rest == "exe" {
		return true
	}
	number, found := strings.CutPrefix(rest, "fd/")
	return found && isNumber(number)
}

// isNumber reports whether text is a decimal number.
func isNumber(text string) bool {
	if text == "" {
		return false
	}
	for _, character := range text {
		if character < '0' || character > '9' {
			return false
		}
	}
	return true
}

// commandOf is what process.args reports: the executable standing in for argv[0], then the arguments. A call that
// failed with a path that could not be read, or an exec by descriptor alone that failed, has no executable; its
// argv[0] is all there is of what was run.
//
// Arguments the kernel gave (args_from_kernel) after an interpreter handler rewrote them (#! scripts, binfmt_misc)
// start with the interpreter and its argument, followed by the path in place of argv[0]; the caller's arguments
// are what follows the path. If the path is not where it should be, the kernel's arguments are reported as they
// are rather than guessed at.
func commandOf(event *tracing_service.BpfExecveEvent, path string, executable string) []string {
	args := argsOf(event)

	if event.ArgsFromKernel != 0 && event.ArgvRewritten != 0 {
		if path == "" || len(args) < 2 {
			return args
		}
		index := slices.Index(args[1:min(len(args), maxInterpreterArgs+1)], path)
		if index < 0 {
			return args
		}
		args = args[index+1:]
	}

	first := executable
	if first == "" && len(args) > 0 {
		first = args[0]
	}
	command := []string{first}
	if len(args) > 1 {
		command = append(command, args[1:]...)
	}
	return command
}

// argsOf is the arguments of an event: each followed by a NUL, in the first ArgsSize bytes of Args. A last argument
// the size cut short is kept as far as it goes.
func argsOf(event *tracing_service.BpfExecveEvent) []string {
	raw := event.Args[:min(int(event.ArgsSize), len(event.Args))]
	if len(raw) == 0 {
		return nil
	}

	parts := bytes.Split(bytes.TrimSuffix(raw, []byte{0}), []byte{0})
	args := make([]string, 0, len(parts))
	for _, part := range parts {
		args = append(args, string(part))
	}
	return args
}

// Run reports execve and execveat calls with what they returned. enterProgram and enterAtProgram read the arguments
// on entry, execProgram replaces what the caller's memory could not give with the kernel's copy once an exec has
// worked, and exitProgram submits the event on exit; the failed attempts of a PATH search are folded into the exec
// that worked (see collapser), so a failure is reported up to lookupWindow after it happened. dropsMap counts the
// events the eBPF side lost, which are logged.
func Run(
	ctx context.Context,
	enterProgram *ebpf.Program,
	enterAtProgram *ebpf.Program,
	execProgram *ebpf.Program,
	exitProgram *ebpf.Program,
	ebpfMap *ebpf.Map,
	dropsMap *ebpf.Map,
) iter.Seq2[*tracing_service.EventResult, error] {
	return func(yield func(*tracing_service.EventResult, error) bool) {
		if enterProgram == nil {
			yield(nil, altshiftErrors.NewWithTrace(nil_error.New("enter program")))
			return
		}

		if enterAtProgram == nil {
			yield(nil, altshiftErrors.NewWithTrace(nil_error.New("enter at program")))
			return
		}

		if execProgram == nil {
			yield(nil, altshiftErrors.NewWithTrace(nil_error.New("exec program")))
			return
		}

		if exitProgram == nil {
			yield(nil, altshiftErrors.NewWithTrace(nil_error.New("exit program")))
			return
		}

		if ebpfMap == nil {
			yield(nil, altshiftErrors.NewWithTrace(nil_error.New("ebpf map")))
			return
		}

		// The enter of execve is attached by the receiver below. A successful execveat exits through
		// sys_exit_execve, a failed one through sys_exit_execveat, so the exit program goes on both.
		// The exec program is a BTF tracepoint (sched_process_exec, which hands it the binprm), attached by its own
		// attach target.
		execLink, err := link.AttachTracing(link.TracingOptions{Program: execProgram})
		if err != nil {
			yield(nil, altshiftErrors.NewWithTrace(fmt.Errorf("link attach tracing: %w", err), execProgram))
			return
		}
		defer func() {
			if err := execLink.Close(); err != nil {
				slog.WarnContext(
					altshiftContext.WithError(ctx, altshiftErrors.NewWithTrace(fmt.Errorf("tracing link close: %w", err), execLink)),
					"An error occurred when closing a tracing link.",
				)
			}
		}()

		for _, tracepoint := range []struct {
			name    string
			program *ebpf.Program
		}{
			{name: "sys_enter_execveat", program: enterAtProgram},
			{name: "sys_exit_execve", program: exitProgram},
			{name: "sys_exit_execveat", program: exitProgram},
		} {
			tracepointLink, err := link.Tracepoint(syscallsGroup, tracepoint.name, tracepoint.program, nil)
			if err != nil {
				yield(nil, altshiftErrors.NewWithTrace(fmt.Errorf("link tracepoint: %w", err), tracepoint.name))
				return
			}
			defer func() {
				if err := tracepointLink.Close(); err != nil {
					slog.WarnContext(
						altshiftContext.WithError(ctx, altshiftErrors.NewWithTrace(fmt.Errorf("tracepoint link close: %w", err), tracepoint.name)),
						"An error occurred when closing a tracepoint link.",
					)
				}
			}()
		}

		var mu sync.Mutex
		receiverCtx, cancelReceiver := context.WithCancel(ctx)
		defer cancelReceiver()

		lookups := newCollapser()
		stopped := false

		// emit yields results until the consumer stops; the caller holds mu.
		emit := func(results []*tracing_service.EventResult) {
			for _, result := range results {
				if stopped || !yield(result, nil) {
					stopped = true
					cancelReceiver()
					return
				}
			}
		}

		// A lookup no later exec ends is a failure once its window has passed, which on a quiet host only the
		// clock can tell. The same loop reports execve events the kernel side lost.
		expiryDone := make(chan struct{})
		var expiryWaitGroup sync.WaitGroup
		expiryWaitGroup.Go(func() {
			ticker := time.NewTicker(time.Second)
			defer ticker.Stop()
			drops := newDropCounter(dropsMap)
			for tick := 1; ; tick++ {
				select {
				case <-expiryDone:
					return
				case now := <-ticker.C:
					mu.Lock()
					if !stopped {
						emit(lookups.expire(now, false))
					}
					mu.Unlock()
					if tick%60 == 0 {
						drops.report(ctx)
					}
				}
			}
		})
		stopExpiry := func() {
			close(expiryDone)
			expiryWaitGroup.Wait()
		}

		// In order: the collapser relies on a process's attempts arriving as it made them.
		// Prefix: only the bytes in use of an event's arguments are submitted.
		err = tracing.RunTracepointOrderedPrefixMapReceiver(
			receiverCtx,
			enterProgram,
			syscallsGroup,
			"sys_enter_execve",
			ebpfMap,
			func(event *tracing_service.BpfExecveEvent) {
				if receiverCtx.Err() != nil {
					return
				}

				if event == nil {
					return
				}

				base := &schema.Base{
					Event: &schema.Event{
						Kind:     "event",
						Category: []string{"process"},
						Type:     []string{"start"},
						Action:   "execve",
						Module:   "tracing",
						Reason:   "An execve call was made.",
						Dataset:  "tracing.execve",
					},
				}

				if err := EnrichWithExecveEvent(base, event); err != nil {
					mu.Lock()
					defer mu.Unlock()
					if !stopped {
						yield(nil, fmt.Errorf("enrich with execve event: %w", err))
						stopped = true
					}
					cancelReceiver()
					return
				}

				mu.Lock()
				defer mu.Unlock()
				if receiverCtx.Err() != nil {
					return
				}
				emit(lookups.add(&attempt{
					result:     &tracing_service.EventResult{Base: base},
					threadId:   event.ThreadId,
					executable: base.Process.Executable,
					errno:      errnoOf(event.ReturnValue),
					receivedAt: time.Now(),
				}))
			},
		)
		stopExpiry()

		// The receiver returns once tracing stops: the lookups still waiting then get no exec that worked.
		mu.Lock()
		defer mu.Unlock()
		if stopped {
			return
		}
		if err != nil {
			yield(nil, fmt.Errorf("run tracing map receiver: %w", err))
			stopped = true
			return
		}
		emit(lookups.expire(time.Now(), true))
	}
}

// dropCounter reports the execve events the eBPF side counted as lost, by where they were lost.
type dropCounter struct {
	ebpfMap  *ebpf.Map
	reported [len(dropPlaces)]uint64
}

// The places the eBPF side counts a lost execve event, by index in the execve_drops map. unstaged_failure is a failed
// call with no staged entry, as one refused before the entry tracepoint has (a seccomp filter returning an errno).
var dropPlaces = [4]string{"stage", "evicted", "ringbuf", "unstaged_failure"}

func newDropCounter(ebpfMap *ebpf.Map) *dropCounter {
	return &dropCounter{ebpfMap: ebpfMap}
}

// report logs a warning when events have been lost since the last report.
func (d *dropCounter) report(ctx context.Context) {
	if d == nil || d.ebpfMap == nil {
		return
	}

	var lost []any
	for index := range dropPlaces {
		var perCpu []uint64
		if err := d.ebpfMap.Lookup(uint32(index), &perCpu); err != nil {
			slog.WarnContext(
				altshiftContext.WithError(ctx, altshiftErrors.NewWithTrace(fmt.Errorf("ebpf map lookup: %w", err), index)),
				"The lost execve events could not be read.",
			)
			return
		}

		var total uint64
		for _, count := range perCpu {
			total += count
		}
		if total > d.reported[index] {
			lost = append(lost, slog.Uint64(dropPlaces[index], total-d.reported[index]))
			d.reported[index] = total
		}
	}

	if len(lost) > 0 {
		slog.WarnContext(ctx, "execve events were lost on the kernel side.", slog.Group("tracing", slog.Group("execve", slog.Group("lost", lost...))))
	}
}
