//go:build linux

package lab

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Linux realization of a process environment: dedicated uid/gid via
// SysProcAttr.Credential (root parent) or explicit same-uid posture,
// empty net/mount/pid/uts/ipc namespaces, own process group, parent-
// death SIGKILL, scrubbed generated environment, private root as cwd,
// no inherited file descriptors beyond the mediation pipes. The worker
// then applies rlimits and Landlock before running its plan.
//
// Namespace creation failure with Required set fails the spawn closed:
// the participant never runs unconfined by silent degradation.

func setWorkerUmask() { syscall.Umask(0o077) }

// SpawnEnvProcess starts the participant process described by spec and
// mediates it through handler. The root must already be provisioned
// (ProvisionEnvRoot) and the plan staged (WriteEnvPlan). The token is
// verified against the spec and retained parent-side for destruction;
// it is never passed to the child.
func SpawnEnvProcess(spec EnvSpec, token string, handler EnvHandler) (*EnvProcess, error) {
	if err := spec.Validate(); err != nil {
		return nil, err
	}
	if spec.Backend != BackendProcess {
		return nil, fmt.Errorf("%w: SpawnEnvProcess needs the process backend; container specs are rendered, not executed, by this package", ErrEnvUnsupported)
	}
	if err := VerifyEnvRoot(spec, token); err != nil {
		return nil, err
	}
	if err := handler.validateFor(spec); err != nil {
		return nil, err
	}
	entry := spec.Entrypoint[0]
	info, err := os.Stat(entry)
	if err != nil {
		return nil, fmt.Errorf("%w: entrypoint %q: %v", ErrInvalidEnvSpec, entry, err)
	}
	if info.IsDir() || info.Mode().Perm()&0o111 == 0 {
		return nil, fmt.Errorf("%w: entrypoint %q is not executable", ErrInvalidEnvSpec, entry)
	}
	// The participant uid must actually reach and execute the
	// entrypoint and enter its working directory; check mode bits
	// explicitly (a root parent's own access proves nothing).
	if err := checkAccessibleBy(entry, spec.UID, spec.GID, true); err != nil {
		return nil, err
	}
	if err := checkAccessibleBy(filepath.Join(spec.Root, "workspace"), spec.UID, spec.GID, false); err != nil {
		return nil, err
	}

	stdinR, stdinW, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	stdoutR, stdoutW, err := os.Pipe()
	if err != nil {
		stdinR.Close()
		stdinW.Close()
		return nil, err
	}

	cmd := exec.Command(entry, spec.Entrypoint[1:]...)
	cmd.Dir = filepath.Join(spec.Root, "workspace")
	cmd.Stdin = stdinR
	cmd.Stdout = stdoutW
	stderr := &boundedBuffer{}
	cmd.Stderr = stderr
	cmd.Env = nil
	for _, e := range append(append([]EnvVar(nil), spec.Env...),
		EnvVar{Name: "LAB_SPEC_HASH", Value: spec.Hash()}) {
		cmd.Env = append(cmd.Env, e.Name+"="+e.Value)
	}

	attr := &syscall.SysProcAttr{
		Setpgid:   true,
		Pdeathsig: syscall.SIGKILL,
	}
	var namespaces []string
	if spec.Namespaces.Net {
		attr.Cloneflags |= unix.CLONE_NEWNET
		namespaces = append(namespaces, "net")
	}
	if spec.Namespaces.Mount {
		attr.Cloneflags |= unix.CLONE_NEWNS
		namespaces = append(namespaces, "mount")
	}
	if spec.Namespaces.PID {
		attr.Cloneflags |= unix.CLONE_NEWPID
		namespaces = append(namespaces, "pid")
	}
	if spec.Namespaces.UTS {
		attr.Cloneflags |= unix.CLONE_NEWUTS
		namespaces = append(namespaces, "uts")
	}
	if spec.Namespaces.IPC {
		attr.Cloneflags |= unix.CLONE_NEWIPC
		namespaces = append(namespaces, "ipc")
	}
	sameUID := false
	if os.Geteuid() == 0 {
		attr.Credential = &syscall.Credential{
			Uid: uint32(spec.UID), Gid: uint32(spec.GID),
			Groups: []uint32{uint32(spec.GID)},
		}
	} else if os.Geteuid() == spec.UID && os.Getegid() == spec.GID {
		if !spec.AllowSameUID {
			stdinR.Close()
			stdinW.Close()
			stdoutR.Close()
			stdoutW.Close()
			return nil, fmt.Errorf("%w: unprivileged parent cannot setuid to dedicated uid %d and spec does not allow same-uid",
				ErrEnvNotConfined, spec.UID)
		}
		sameUID = true
	} else {
		stdinR.Close()
		stdinW.Close()
		stdoutR.Close()
		stdoutW.Close()
		return nil, fmt.Errorf("%w: unprivileged parent uid %d cannot spawn environment for uid %d",
			ErrEnvNotConfined, os.Geteuid(), spec.UID)
	}
	cmd.SysProcAttr = attr

	if err := cmd.Start(); err != nil {
		stdinR.Close()
		stdinW.Close()
		stdoutR.Close()
		stdoutW.Close()
		if spec.Namespaces.Required && attr.Cloneflags != 0 {
			return nil, fmt.Errorf("%w: namespace creation failed and spec requires it: %v",
				ErrEnvNotConfined, err)
		}
		return nil, err
	}
	stdinR.Close()
	stdoutW.Close()

	p := &EnvProcess{
		Spec: spec, token: token, handler: handler, cmd: cmd,
		stdin: stdinW, stderr: stderr,
		done: make(chan struct{}), mediated: make(chan struct{}),
		Report: EnvSpawnReport{
			PID: cmd.Process.Pid, PGID: cmd.Process.Pid,
			UID: spec.UID, GID: spec.GID, SameUID: sameUID,
			NamespacesApplied: namespaces, SpecHash: spec.Hash(),
		},
	}
	go func() {
		p.waitErr = cmd.Wait()
		close(p.done)
	}()
	go p.mediate(stdoutR)
	// Wall-clock bound from the spec: a participant that outlives its
	// timeout is killed as a group. Destroy remains the verified path.
	go func() {
		select {
		case <-p.done:
		case <-time.After(time.Duration(spec.Resources.TimeoutSeconds) * time.Second):
			killProcessGroup(p.Report.PGID, true)
		}
	}()
	return p, nil
}

func killProcessGroup(pgid int, hard bool) {
	if pgid <= 1 {
		return
	}
	sig := syscall.SIGTERM
	if hard {
		sig = syscall.SIGKILL
	}
	_ = syscall.Kill(-pgid, sig)
}

func processExists(pid int) bool {
	if pid <= 0 {
		return false
	}
	err := syscall.Kill(pid, 0)
	return err == nil || err == syscall.EPERM
}

func processGroupExists(pgid int) bool {
	if pgid <= 1 {
		return false
	}
	err := syscall.Kill(-pgid, 0)
	return err == nil || err == syscall.EPERM
}

// --- worker-side confinement (runs inside the participant process) ---

// Landlock access rights (linux/landlock.h), ABI v1 bits 0..12, v2
// REFER bit 13, v3 TRUNCATE bit 14.
const (
	llExecute    = 1 << 0
	llWriteFile  = 1 << 1
	llReadFile   = 1 << 2
	llReadDir    = 1 << 3
	llRemoveDir  = 1 << 4
	llRemoveFile = 1 << 5
	llMakeChar   = 1 << 6
	llMakeDir    = 1 << 7
	llMakeReg    = 1 << 8
	llMakeSock   = 1 << 9
	llMakeFifo   = 1 << 10
	llMakeBlock  = 1 << 11
	llMakeSym    = 1 << 12
	llRefer      = 1 << 13
	llTruncate   = 1 << 14
	llIoctlDev   = 1 << 15
)

type landlockRulesetAttr struct {
	HandledAccessFS uint64
}

type landlockPathBeneathAttr struct {
	AllowedAccess uint64
	ParentFD      int32
	_             int32
}

// applyWorkerConfinement sets rlimits and, when required, the Landlock
// ruleset: full access (minus execute) inside the environment root,
// read+execute on the fixed entrypoint binary, read on /proc (pid
// namespace hides other processes), read/write on /dev/null, and
// nothing else — no other participant's root, no host home, no Docker
// socket, no /tmp. Returns the Landlock ABI version applied (0 = not
// required). Any failure with LandlockRequired is fatal to the worker.
func applyWorkerConfinement(spec EnvSpec) (int, error) {
	r := spec.Resources
	limits := []struct {
		resource int
		value    uint64
	}{
		{unix.RLIMIT_NOFILE, uint64(r.MaxOpenFiles)},
		{unix.RLIMIT_FSIZE, uint64(r.MaxFileBytes)},
		{unix.RLIMIT_CPU, uint64(r.CPUSeconds)},
		{unix.RLIMIT_CORE, 0},
	}
	if spec.UID != 0 {
		limits = append(limits, struct {
			resource int
			value    uint64
		}{unix.RLIMIT_NPROC, uint64(r.PidsLimit)})
	}
	for _, l := range limits {
		if err := unix.Setrlimit(l.resource, &unix.Rlimit{Cur: l.value, Max: l.value}); err != nil {
			return 0, fmt.Errorf("setrlimit %d: %w", l.resource, err)
		}
	}
	if !spec.FS.LandlockRequired {
		return 0, nil
	}
	abi, err := landlockABI()
	if err != nil {
		return 0, fmt.Errorf("%w: landlock unavailable: %v", ErrEnvNotConfined, err)
	}
	handled := uint64(llExecute | llWriteFile | llReadFile | llReadDir |
		llRemoveDir | llRemoveFile | llMakeChar | llMakeDir | llMakeReg |
		llMakeSock | llMakeFifo | llMakeBlock | llMakeSym)
	if abi >= 2 {
		handled |= llRefer
	}
	if abi >= 3 {
		handled |= llTruncate
	}
	if abi >= 5 {
		handled |= llIoctlDev
	}
	attr := landlockRulesetAttr{HandledAccessFS: handled}
	fd, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET,
		uintptr(unsafe.Pointer(&attr)), unsafe.Sizeof(attr), 0)
	if errno != 0 {
		return 0, fmt.Errorf("%w: landlock_create_ruleset: %v", ErrEnvNotConfined, errno)
	}
	defer unix.Close(int(fd))
	rootAccess := handled &^ llExecute &^ llMakeChar &^ llMakeBlock &^ llIoctlDev
	rules := []struct {
		path   string
		access uint64
	}{
		{spec.Root, rootAccess},
		{spec.Entrypoint[0], llExecute | llReadFile},
		{"/proc", llReadFile | llReadDir},
		{"/dev/null", llReadFile | llWriteFile},
	}
	for _, rule := range rules {
		pathFD, err := unix.Open(rule.path, unix.O_PATH|unix.O_CLOEXEC, 0)
		if err != nil {
			return 0, fmt.Errorf("%w: landlock open %q: %v", ErrEnvNotConfined, rule.path, err)
		}
		pathAttr := landlockPathBeneathAttr{AllowedAccess: rule.access & handled, ParentFD: int32(pathFD)}
		_, _, errno := unix.Syscall6(unix.SYS_LANDLOCK_ADD_RULE,
			fd, 1, /* LANDLOCK_RULE_PATH_BENEATH */
			uintptr(unsafe.Pointer(&pathAttr)), 0, 0, 0)
		unix.Close(pathFD)
		if errno != 0 {
			return 0, fmt.Errorf("%w: landlock_add_rule %q: %v", ErrEnvNotConfined, rule.path, errno)
		}
	}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return 0, fmt.Errorf("%w: no_new_privs: %v", ErrEnvNotConfined, err)
	}
	// Landlock and no_new_privs are per-thread: without TSYNC another
	// runtime thread could exec/read outside the ruleset (measured:
	// the /bin/sh probe intermittently succeeded). TSYNC (ABI >= 4)
	// synchronizes the restriction across every thread; on older
	// kernels the worker additionally locks its main goroutine to the
	// confined thread (RunEnvWorker), which covers plan execution but
	// not arbitrary goroutines a participant binary might spawn.
	var flags uintptr
	if abi >= 4 {
		flags = 1 // LANDLOCK_RESTRICT_SELF_TSYNC
	}
	_, _, errno = unix.Syscall(unix.SYS_LANDLOCK_RESTRICT_SELF, fd, flags, 0)
	if errno != 0 {
		return 0, fmt.Errorf("%w: landlock_restrict_self: %v", ErrEnvNotConfined, errno)
	}
	return abi, nil
}

func landlockABI() (int, error) {
	// LANDLOCK_CREATE_RULESET_VERSION = 1<<0 with NULL attr, size 0.
	abi, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, 0, 0, 1)
	if errno != 0 {
		return 0, errno
	}
	if abi < 1 {
		return 0, fmt.Errorf("landlock abi %d", abi)
	}
	return int(abi), nil
}

// checkAccessibleBy verifies, from mode bits and ownership, that
// uid/gid can traverse every ancestor of path and (for a file) execute
// it, or (for a directory) enter it.
func checkAccessibleBy(path string, uid, gid int, file bool) error {
	can := func(info os.FileInfo, need os.FileMode) bool {
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return false
		}
		perm := info.Mode().Perm()
		switch {
		case int(st.Uid) == uid:
			return perm&(need<<6) != 0
		case int(st.Gid) == gid:
			return perm&(need<<3) != 0
		default:
			return perm&need != 0
		}
	}
	dir := path
	if file {
		info, err := os.Stat(path)
		if err != nil {
			return err
		}
		if !can(info, 0o1) {
			return fmt.Errorf("%w: entrypoint %q not executable by uid %d", ErrEnvNotConfined, path, uid)
		}
		dir = filepath.Dir(path)
	}
	for {
		info, err := os.Stat(dir)
		if err != nil {
			return err
		}
		if !can(info, 0o1) {
			return fmt.Errorf("%w: directory %q not traversable by uid %d", ErrEnvNotConfined, dir, uid)
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return nil
		}
		dir = parent
	}
}
