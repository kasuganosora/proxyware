package panel

import (
	"fmt"
	"os"
	"runtime"
	"testing"
)

// AppKit requires the process's main OS thread. Go's testing package starts
// every test on its own goroutine, and ui/platform/darwin.Init calls
// runtime.LockOSThread() on whichever goroutine happens to run the test. With
// several Metal frame tests in one process, later tests can land on a fresh,
// non-main thread and crash with "NSWindow should only be instantiated on the
// main thread!".
//
// Fix: reserve the main OS thread for TestMain's goroutine and run m.Run() on
// a background goroutine. GUI helpers submit their AppKit work through
// onMainThread, which the dispatcher below executes on the reserved thread.
// Non-GUI tests keep running normally on their own goroutines.
type mainThreadJob struct {
	fn   func() error
	done chan error
}

var (
	mainThreadJobs = make(chan mainThreadJob)
	mainThreadExit = make(chan int, 1)
)

func TestMain(m *testing.M) {
	runtime.LockOSThread()
	go func() { mainThreadExit <- m.Run() }()
	for {
		select {
		case job := <-mainThreadJobs:
			job.done <- runOnMainThread(job.fn)
		case code := <-mainThreadExit:
			os.Exit(code)
		}
	}
}

// runOnMainThread converts a panic inside a job into an error so the
// dispatcher goroutine itself never dies (it owns the main OS thread).
func runOnMainThread(fn func() error) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("main-thread panic: %v", r)
		}
	}()
	return fn()
}

// onMainThread must never be called from the dispatcher goroutine itself.
func onMainThread(fn func() error) error {
	job := mainThreadJob{fn: fn, done: make(chan error, 1)}
	mainThreadJobs <- job
	return <-job.done
}
