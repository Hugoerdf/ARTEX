//go:build !linux

package lab

import "fmt"

// Non-Linux stub: the process backend's confinement (namespaces,
// dedicated uid, Landlock) is Linux-only. Specs still validate and
// container args still render; spawning fails closed rather than
// running a participant unconfined.

func setWorkerUmask() {}

func SpawnEnvProcess(spec EnvSpec, token string, handler EnvHandler) (*EnvProcess, error) {
	return nil, fmt.Errorf("%w: process environments require Linux namespaces/Landlock", ErrEnvUnsupported)
}

func killProcessGroup(pgid int, hard bool) {}

func processExists(pid int) bool { return false }

func processGroupExists(pgid int) bool { return false }

func applyWorkerConfinement(spec EnvSpec) (int, error) {
	if spec.FS.LandlockRequired {
		return 0, fmt.Errorf("%w: landlock requires Linux", ErrEnvNotConfined)
	}
	return 0, nil
}
