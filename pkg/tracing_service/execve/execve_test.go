package execve

import (
	"slices"
	"strings"
	"testing"

	"github.com/altshiftab/utils_go/pkg/schema"
	"github.com/vphpersson/tracing/pkg/tracing_service"
)

// filenameBytes copies a string into the null-padded fixed-width field the eBPF
// programs report a filename in.
func filenameBytes(value string) [1024]uint8 {
	var out [1024]uint8
	copy(out[:], value)
	return out
}

// withArgs packs arguments into an event as the eBPF side does: each followed by a NUL.
func withArgs(event *tracing_service.BpfExecveEvent, args ...string) *tracing_service.BpfExecveEvent {
	offset := 0
	for _, arg := range args {
		offset += copy(event.Args[offset:], arg)
		offset++
	}
	event.ArgsSize = uint32(offset)
	return event
}

func TestEnrichGuards(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name  string
		base  *schema.Base
		event *tracing_service.BpfExecveEvent
	}{
		{name: "nil base", base: nil, event: &tracing_service.BpfExecveEvent{}},
		{name: "nil event", base: &schema.Base{}, event: nil},
		{name: "both nil", base: nil, event: nil},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			if err := EnrichWithExecveEvent(testCase.base, testCase.event); err != nil {
				t.Errorf("expected no error, got %v", err)
			}

			if testCase.base != nil && testCase.base.Timestamp != "" {
				t.Error("expected base to be left untouched")
			}
		})
	}
}

func TestEnrichWithExecveEvent(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name         string
		filename     string
		args         []string
		argsSize     uint32
		processId    uint32
		expectedArgs []string
	}{
		{
			name:         "executable with no arguments",
			filename:     "/usr/bin/true",
			processId:    4242,
			expectedArgs: []string{"/usr/bin/true"},
		},
		{
			name:         "the path stands in for argv[0]",
			filename:     "/usr/bin/ls",
			args:         []string{"ls", "-l", "/tmp"},
			processId:    4243,
			expectedArgs: []string{"/usr/bin/ls", "-l", "/tmp"},
		},
		{
			name:         "an empty argument is kept",
			filename:     "/usr/bin/ssh",
			args:         []string{"ssh", "host", ""},
			processId:    4244,
			expectedArgs: []string{"/usr/bin/ssh", "host", ""},
		},
		{
			name:         "a size beyond the buffer is not read past",
			filename:     "/usr/bin/ls",
			args:         []string{"ls", "-l"},
			argsSize:     1 << 20,
			processId:    4245,
			expectedArgs: nil,
		},
		{
			name:         "empty filename",
			filename:     "",
			processId:    4246,
			expectedArgs: []string{""},
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			event := withArgs(&tracing_service.BpfExecveEvent{
				TimestampNs: 1_000_000_000,
				ProcessId:   testCase.processId,
				Filename:    filenameBytes(testCase.filename),
			}, testCase.args...)
			if testCase.argsSize != 0 {
				event.ArgsSize = testCase.argsSize
			}

			base := &schema.Base{}
			if err := EnrichWithExecveEvent(base, event); err != nil {
				t.Fatalf("expected no error, got %v", err)
			}

			if base.Timestamp == "" {
				t.Error("expected a timestamp")
			}

			if base.Process == nil {
				t.Fatal("expected process to be set")
			}

			if base.Process.Pid != int(testCase.processId) {
				t.Errorf("expected pid %d, got %d", testCase.processId, base.Process.Pid)
			}

			if testCase.filename != "" && !strings.Contains(base.Process.Executable, testCase.filename) {
				t.Errorf("expected executable to contain %q, got %q", testCase.filename, base.Process.Executable)
			}

			if testCase.expectedArgs != nil && !slices.Equal(base.Process.Args, testCase.expectedArgs) {
				t.Errorf("args %q, want %q", base.Process.Args, testCase.expectedArgs)
			}
			if base.Process.ArgsCount != len(base.Process.Args) {
				t.Errorf("args count %d, want %d", base.Process.ArgsCount, len(base.Process.Args))
			}
		})
	}
}

func TestEnrichExecveVariants(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name           string
		variant        uint32
		threadId       uint32
		expectedAction string
		expectedReason string
	}{
		{name: "execve", variant: 0, threadId: 7, expectedAction: "execve", expectedReason: "An execve call was made."},
		{name: "execveat", variant: execveatVariant, threadId: 8, expectedAction: "execveat", expectedReason: "An execveat call was made."},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			event := &tracing_service.BpfExecveEvent{
				TimestampNs:    1_000_000_000,
				ProcessId:      7,
				ThreadId:       testCase.threadId,
				SyscallVariant: testCase.variant,
				Filename:       filenameBytes("/usr/bin/crun"),
			}
			base := &schema.Base{Event: &schema.Event{Action: "execve", Reason: "An execve call was made."}}
			if err := EnrichWithExecveEvent(base, event); err != nil {
				t.Fatalf("expected no error, got %v", err)
			}

			if base.Event.Action != testCase.expectedAction {
				t.Errorf("action %q, want %q", base.Event.Action, testCase.expectedAction)
			}
			if base.Event.Reason != testCase.expectedReason {
				t.Errorf("reason %q, want %q", base.Event.Reason, testCase.expectedReason)
			}
			if base.Process.Thread == nil || base.Process.Thread.Id != int(testCase.threadId) {
				t.Errorf("thread %+v, want id %d", base.Process.Thread, testCase.threadId)
			}
		})
	}
}

func TestEnrichExecByDescriptorWithoutPath(t *testing.T) {
	t.Parallel()

	event := withArgs(&tracing_service.BpfExecveEvent{TimestampNs: 1_000_000_000, ProcessId: 9}, "hostname-file", "-x")

	base := &schema.Base{}
	if err := EnrichWithExecveEvent(base, event); err != nil {
		t.Fatalf("expected no error, got %v", err)
	}
	if base.Process.Executable != "" || base.Process.Name != "" {
		t.Errorf("executable %q, name %q, want both empty", base.Process.Executable, base.Process.Name)
	}
	if want := "hostname-file -x"; base.Process.CommandLine != want {
		t.Errorf("command line %q, want %q", base.Process.CommandLine, want)
	}
}

func TestArgsOf(t *testing.T) {
	t.Parallel()

	// "echo hello" and its NUL, less the last four bytes.
	cutShort := withArgs(&tracing_service.BpfExecveEvent{}, "sh", "-c", "echo hello")
	cutShort.ArgsSize -= 4

	testCases := []struct {
		name  string
		event *tracing_service.BpfExecveEvent
		want  []string
	}{
		{name: "no arguments", event: &tracing_service.BpfExecveEvent{}, want: nil},
		{name: "one argument", event: withArgs(&tracing_service.BpfExecveEvent{}, "true"), want: []string{"true"}},
		{name: "one empty argument", event: withArgs(&tracing_service.BpfExecveEvent{}, ""), want: []string{""}},
		{
			name:  "several, empty ones kept",
			event: withArgs(&tracing_service.BpfExecveEvent{}, "a", "", "b", ""),
			want:  []string{"a", "", "b", ""},
		},
		{name: "a last argument cut short is kept as far as it goes", event: cutShort, want: []string{"sh", "-c", "echo he"}},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			if got := argsOf(testCase.event); !slices.Equal(got, testCase.want) {
				t.Errorf("%q, want %q", got, testCase.want)
			}
		})
	}
}

func TestCString(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name  string
		field []byte
		want  string
	}{
		{name: "empty field", field: nil, want: ""},
		{name: "all NUL", field: make([]byte, 8), want: ""},
		{name: "no NUL", field: []byte("/usr/bin/true"), want: "/usr/bin/true"},
		{name: "the tail of an earlier, longer string is cut", field: []byte("/bin/ls\x00in/longer-earlier-path\x00"), want: "/bin/ls"},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			if got := cString(testCase.field); got != testCase.want {
				t.Errorf("%q, want %q", got, testCase.want)
			}
		})
	}
}

func TestIsLinkPath(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name string
		path string
		want bool
	}{
		{name: "a descriptor", path: "/dev/fd/3", want: true},
		{name: "a descriptor of several digits", path: "/dev/fd/1023", want: true},
		{name: "no number", path: "/dev/fd/", want: false},
		{name: "relative to a directory descriptor", path: "/dev/fd/3/job.sh", want: false},
		{name: "not a number", path: "/dev/fd/x", want: false},
		{name: "a descriptor of this process", path: "/proc/self/fd/15", want: true},
		{name: "a descriptor of this thread", path: "/proc/thread-self/fd/15", want: true},
		{name: "a descriptor of a process by number", path: "/proc/4242/fd/7", want: true},
		{name: "this process's executable", path: "/proc/self/exe", want: true},
		{name: "a process's executable by number", path: "/proc/4242/exe", want: true},
		{name: "past a descriptor of a process", path: "/proc/self/fd/15/x", want: false},
		{name: "a descriptor of no process", path: "/proc/x/fd/15", want: false},
		{name: "a descriptor with no number", path: "/proc/self/fd/", want: false},
		{name: "another file of a process", path: "/proc/self/cwd", want: false},
		{name: "a process and nothing more", path: "/proc/self", want: false},
		{name: "a program of that name", path: "/usr/bin/exe", want: false},
		{name: "empty", path: "", want: false},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			if got := isLinkPath(testCase.path); got != testCase.want {
				t.Errorf("%q: %t, want %t", testCase.path, got, testCase.want)
			}
		})
	}
}

func exeNameBytes(value string) [256]uint8 {
	var out [256]uint8
	copy(out[:], value)
	return out
}

func TestEnrichExecutable(t *testing.T) {
	t.Parallel()

	staleTail := filenameBytes("/usr/bin/longer-earlier-path")
	copy(staleTail[:], "/bin/ls\x00")

	testCases := []struct {
		name               string
		variant            uint32
		filename           [1024]uint8
		exeName            string
		expectedExecutable string
		expectedName       string
	}{
		{
			name:               "the kernel's shorter copy over the entry's read",
			filename:           staleTail,
			expectedExecutable: "/bin/ls",
			expectedName:       "ls",
		},
		{
			name:               "an execveat by descriptor alone is named by its file",
			variant:            execveatVariant,
			filename:           filenameBytes("/dev/fd/5"),
			exeName:            "crun",
			expectedExecutable: "crun",
			expectedName:       "crun",
		},
		{
			name:               "an execveat by descriptor alone that failed keeps the descriptor",
			variant:            execveatVariant,
			filename:           filenameBytes("/dev/fd/5"),
			expectedExecutable: "/dev/fd/5",
			expectedName:       "5",
		},
		{
			name:               "an execveat relative to a directory descriptor keeps its path",
			variant:            execveatVariant,
			filename:           filenameBytes("/dev/fd/5/job.sh"),
			exeName:            "job.sh",
			expectedExecutable: "/dev/fd/5/job.sh",
			expectedName:       "job.sh",
		},
		{
			name:               "an execve of a descriptor path is named by its file",
			filename:           filenameBytes("/dev/fd/5"),
			exeName:            "crun",
			expectedExecutable: "crun",
			expectedName:       "crun",
		},
		{
			name:               "systemd's executor, run from a descriptor of its own",
			filename:           filenameBytes("/proc/self/fd/15"),
			exeName:            "systemd-executor",
			expectedExecutable: "systemd-executor",
			expectedName:       "systemd-executor",
		},
		{
			name:               "a program re-executing itself",
			filename:           filenameBytes("/proc/self/exe"),
			exeName:            "podman",
			expectedExecutable: "podman",
			expectedName:       "podman",
		},
		{
			name:               "a failed exec through a link keeps the link",
			filename:           filenameBytes("/proc/self/exe"),
			expectedExecutable: "/proc/self/exe",
			expectedName:       "exe",
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			event := withArgs(&tracing_service.BpfExecveEvent{
				TimestampNs:    1_000_000_000,
				ProcessId:      11,
				SyscallVariant: testCase.variant,
				Filename:       testCase.filename,
				ExeName:        exeNameBytes(testCase.exeName),
			}, "argv0", "-x")

			base := &schema.Base{}
			if err := EnrichWithExecveEvent(base, event); err != nil {
				t.Fatalf("expected no error, got %v", err)
			}
			if base.Process.Executable != testCase.expectedExecutable {
				t.Errorf("executable %q, want %q", base.Process.Executable, testCase.expectedExecutable)
			}
			if base.Process.Name != testCase.expectedName {
				t.Errorf("name %q, want %q", base.Process.Name, testCase.expectedName)
			}
			if want := []string{testCase.expectedExecutable, "-x"}; !slices.Equal(base.Process.Args, want) {
				t.Errorf("args %q, want %q", base.Process.Args, want)
			}
		})
	}
}

func TestCommandOf(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name       string
		fromKernel bool
		rewritten  bool
		path       string
		executable string
		args       []string
		want       []string
	}{
		{
			name:       "arguments read on entry",
			path:       "/usr/bin/ls",
			executable: "/usr/bin/ls",
			args:       []string{"ls", "-l"},
			want:       []string{"/usr/bin/ls", "-l"},
		},
		{
			name:       "the kernel's arguments, not rewritten",
			fromKernel: true,
			path:       "/usr/bin/unix_chkpwd",
			executable: "/usr/bin/unix_chkpwd",
			args:       []string{"unix_chkpwd", "vph", "nullok"},
			want:       []string{"/usr/bin/unix_chkpwd", "vph", "nullok"},
		},
		{
			name:       "a #! script: the interpreter is taken off",
			fromKernel: true,
			rewritten:  true,
			path:       "./job.sh",
			executable: "./job.sh",
			args:       []string{"/bin/sh", "./job.sh", "x"},
			want:       []string{"./job.sh", "x"},
		},
		{
			name:       "a #! script with an interpreter argument",
			fromKernel: true,
			rewritten:  true,
			path:       "./job.py",
			executable: "./job.py",
			args:       []string{"/usr/bin/env", "python3", "./job.py", "a", "b"},
			want:       []string{"./job.py", "a", "b"},
		},
		{
			name:       "a script whose argument is its own path",
			fromKernel: true,
			rewritten:  true,
			path:       "./job.sh",
			executable: "./job.sh",
			args:       []string{"/bin/sh", "./job.sh", "./job.sh"},
			want:       []string{"./job.sh", "./job.sh"},
		},
		{
			name:       "rewritten, the path not where it should be: reported as given",
			fromKernel: true,
			rewritten:  true,
			path:       "./job.sh",
			executable: "./job.sh",
			args:       []string{"/bin/sh", "-e", "-x", "./job.sh", "y"},
			want:       []string{"/bin/sh", "-e", "-x", "./job.sh", "y"},
		},
		{
			name:       "rewritten, the interpreter alone",
			fromKernel: true,
			rewritten:  true,
			path:       "./job.sh",
			executable: "./job.sh",
			args:       []string{"/bin/sh"},
			want:       []string{"/bin/sh"},
		},
		{
			name:       "rewritten, no path: reported as given",
			fromKernel: true,
			rewritten:  true,
			args:       []string{"/bin/sh", "", "x"},
			want:       []string{"/bin/sh", "", "x"},
		},
		{
			name: "no executable: argv[0] stands",
			args: []string{"hostname-file", "-x"},
			want: []string{"hostname-file", "-x"},
		},
		{
			name:       "no arguments: the executable alone",
			path:       "/usr/bin/true",
			executable: "/usr/bin/true",
			want:       []string{"/usr/bin/true"},
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			event := withArgs(&tracing_service.BpfExecveEvent{}, testCase.args...)
			if testCase.fromKernel {
				event.ArgsFromKernel = 1
			}
			if testCase.rewritten {
				event.ArgvRewritten = 1
			}

			if got := commandOf(event, testCase.path, testCase.executable); !slices.Equal(got, testCase.want) {
				t.Errorf("%q, want %q", got, testCase.want)
			}
		})
	}
}
