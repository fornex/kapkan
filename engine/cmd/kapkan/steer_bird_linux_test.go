//go:build linux

package main

import "syscall"

// steerBirdDieWithTest has the kernel kill the script's shell when the test
// binary dies, with or without its cleanups, wherever the shell is: mid-round,
// or paced by the real sleep, whose wrapper would take its group down only at
// the next period (TestSteerBirdAgainstARealNode). A child it was running (a
// curl, the real sleep) ends on its own.
// Pdeathsig fires when the thread that started the shell exits, and Go ends a
// thread only when a goroutine exits locked to it (runtime.LockOSThread).
func steerBirdDieWithTest(attr *syscall.SysProcAttr) { attr.Pdeathsig = syscall.SIGKILL }
