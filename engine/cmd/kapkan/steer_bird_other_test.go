//go:build !linux

package main

import "syscall"

// steerBirdDieWithTest does nothing off Linux (steer_bird_linux_test.go):
// macOS's SysProcAttr has no Pdeathsig. There the fake sleep, or
// TestSteerBirdAgainstARealNode's wrapper over the real one, takes the
// script's group down once the test binary is gone, at the latest when the
// script next sleeps.
func steerBirdDieWithTest(*syscall.SysProcAttr) {}
