package main

// kapkan-steer-bird (engine/deploy) is a shell script, so it is tested by
// running it: under every POSIX sh this host has, with the real curl against
// a fake GET /steer (an httptest.Server), and with fakes first on PATH for
// the :443 probe, the kernel-table grep, birdc and sleep. The fake sleep ends
// a round: the script waits in it until the test releases it, so the tests
// step through rounds in lockstep ("fires on the third period, not the
// second" is exact) and none of them waits out a period.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/kapkan-io/kapkan/internal/edge/node"
	"github.com/kapkan-io/kapkan/internal/edge/steer"
)

// steerBirdScript is the shipped consumer, from this package's directory.
const steerBirdScript = "../../deploy/kapkan-steer-bird"

// steerBirdProbe is the :443 probe's command line, as the fake curl logs it.
const steerBirdProbe = "-q --noproxy * -sk -o /dev/null -m2 https://127.0.0.1/"

// steerBirdListen443 is what the script greps the kernel's TCP tables for: a
// LISTEN socket (0A) on local port 443 (01BB), whatever its address.
const steerBirdListen443 = "^ *[0-9]*: [0-9A-F]*:01BB [0-9A-F]*:[0-9A-F]* 0A "

// steerBirdOwnerRead is the read of who holds status_listen's port, as the
// fake grep logs its arguments: the LISTEN rows on that port, whatever their
// address, from tcp and (when the kernel has it) tcp6.
func steerBirdOwnerRead(port int) string {
	read := fmt.Sprintf("-h ^ *[0-9]*: [0-9A-F]*:%04X [0-9A-F]*:[0-9A-F]* 0A  /proc/net/tcp", port)
	if _, err := os.Stat("/proc/net/tcp6"); err == nil {
		read += " /proc/net/tcp6"
	}
	return read
}

// The fakes, written into the rig's bin/ by fmt.Sprintf: F is the rig's
// directory, and REAL_CURL and REAL_GREP the real tools, looked up before PATH
// changes.

// sleep: one call ends one round. It returns, with 0, when the test writes a
// line to the F/release FIFO. No signal: a killed sleep would make dash/bash
// print "Terminated" on stderr, and a trap that interrupts `wait` crashed
// macOS's bash 3.2 (SIGSEGV) where it runs under Rosetta, a child of an x86_64
// bash. The test binary holds the FIFO open while it runs, so the read ends
// without a line only once the binary is gone. Gone without its cleanups (a
// -timeout panic, ^C), the binary kills nothing: the fake then kills its own
// process group, the script's (on Linux the kernel kills the shell too:
// steerBirdDieWithTest). It also checks that the binary still runs before it
// opens the FIFO, an open that with no writer left would block for good: a
// script that was mid-round when the binary died comes here next. Arguments:
// dir, the test binary's PID.
const steerFakeSleep = `#!/bin/sh
F=%q
echo "$*" >> "$F/sleep.log"
n=$(( $(cat "$F/round") + 1 ))
echo "$n" > "$F/round.new" && mv -f "$F/round.new" "$F/round"
kill -0 %d 2>/dev/null || kill -KILL 0
read -r line < "$F/release" || kill -KILL 0
`

// curl: the :443 probe is scripted, everything else is the real curl.
// Arguments: dir, REAL_CURL.
const steerFakeCurl = `#!/bin/sh
F=%q
for a; do
  if [ "$a" = "https://127.0.0.1/" ]; then
    printf '%%s\n' "$*" >> "$F/probe.log"
    exit "$(cat "$F/probe.rc")"
  fi
done
exec %q "$@"
`

// grep: the kernel-table reads are scripted, everything else is the real
// grep. The :443 read (its pattern names port 01BB) answers F/tables.rc and
// F/tables.err; the read of who holds status_listen's port answers
// F/owner.rows, F/owner.err and F/owner.rc, and is an event too. Arguments:
// dir, REAL_GREP.
const steerFakeGrep = `#!/bin/sh
F=%q
for a; do
  case $a in
  /proc/net/tcp | /proc/net/tcp6)
    case $* in
    *':01BB '*)
      printf '%%s\n' "$*" >> "$F/tables.log"
      [ -f "$F/tables.err" ] && cat "$F/tables.err" >&2
      exit "$(cat "$F/tables.rc" 2>/dev/null || echo 1)"
      ;;
    esac
    printf '%%s\n' "$*" >> "$F/owner.log"
    printf 'grep %%s\n' "$*" >> "$F/events.log"
    [ -f "$F/owner.err" ] && cat "$F/owner.err" >&2
    cat "$F/owner.rows"
    exit "$(cat "$F/owner.rc")"
    ;;
  esac
done
exec %q "$@"
`

// birdc: bird2's replies, state in F/bird/<protocol>; F/bird.down = no socket; F/birdc.once = one
// reply (on stderr, exit 1), then removed. Argument: dir.
const steerFakeBirdc = `#!/bin/sh
F=%q
printf '%%s\n' "$*" >> "$F/birdc.log"
printf 'birdc %%s\n' "$*" >> "$F/events.log"
if [ -f "$F/birdc.once" ]; then
  cat "$F/birdc.once" >&2; rm -f "$F/birdc.once"; exit 1
fi
if [ -e "$F/bird.down" ]; then
  echo "Unable to connect to server control socket (/run/bird/bird.ctl): No such file or directory" >&2
  exit 1
fi
[ "$1" = -s ] && shift 2
echo "BIRD 2.17.6 ready."
if [ "$1 $2" = "show protocols" ]; then
  p=$3
  if [ -f "$F/bird/$p" ]; then
    echo "Name       Proto      Table      State  Since         Info"
    printf '%%-10s %%-10s %%-10s %%-6s %%-12s  %%s\n' "$p" Static master4 "$(cat "$F/bird/$p")" "2026-12-22 10:00:00" ""
    exit 0
  fi
  case $p in master4) echo "Protocol name required"; exit 1 ;; esac
  echo "syntax error, unexpected CF_SYM_UNDEFINED, expecting END or CF_SYM_KNOWN or TEXT or ALL"; exit 1
fi
p=$2
if [ ! -f "$F/bird/$p" ]; then echo "syntax error, unexpected CF_SYM_UNDEFINED, expecting CF_SYM_KNOWN or TEXT or ALL"; exit 1; fi
st=$(cat "$F/bird/$p")
case $1 in
enable) if [ "$st" = up ]; then echo "$p: already enabled"; else echo up > "$F/bird/$p"; echo "$p: enabled"; fi ;;
disable) if [ "$st" = down ]; then echo "$p: already disabled"; else echo down > "$F/bird/$p"; echo "$p: disabled"; fi ;;
*) echo "syntax error"; exit 1 ;;
esac
`

// steerBirdShells is /bin/sh, then dash, "bash --posix" and "busybox sh"
// when on PATH: one per binary (symlinks resolved) and arguments, so a
// /bin/sh that is dash runs once. A shell that runs its own sleep or grep
// before PATH's is left out (steerShellUsesPath). Never empty.
func steerBirdShells(t *testing.T) [][]string {
	t.Helper()
	var shells [][]string
	seen := map[string]bool{}
	for _, c := range [][]string{{"/bin/sh"}, {"dash"}, {"bash", "--posix"}, {"busybox", "sh"}} {
		path, err := exec.LookPath(c[0])
		if err != nil {
			continue
		}
		resolved, err := filepath.EvalSymlinks(path)
		if err != nil {
			resolved = path
		}
		key := strings.Join(append([]string{resolved}, c[1:]...), " ")
		if seen[key] {
			continue
		}
		seen[key] = true
		shell := append([]string{path}, c[1:]...)
		if !steerShellUsesPath(t, shell) {
			t.Logf("%s runs its own sleep or grep before PATH's (a busybox built with FEATURE_SH_STANDALONE): the rig cannot put its fakes in front there, so it skips that shell", strings.Join(shell, " "))
			continue
		}
		shells = append(shells, shell)
	}
	if len(shells) == 0 {
		t.Fatal("no /bin/sh that runs PATH's sleep and grep: kapkan-steer-bird runs under a POSIX sh, and the rig steps its rounds through a fake sleep")
	}
	return shells
}

// steerShellUsesPath reports whether shell runs the sleep and the grep it
// finds on PATH. The rig steps rounds through a fake sleep and scripts the
// kernel's tables through a fake grep; a shell that prefers its own (busybox
// with FEATURE_SH_STANDALONE, as GitHub's Ubuntu runners ship it) would run
// the real ones, and every round would wait out the test's timeout.
func steerShellUsesPath(t *testing.T, shell []string) bool {
	t.Helper()
	dir := t.TempDir()
	for _, tool := range []string{"sleep", "grep"} {
		if err := os.WriteFile(filepath.Join(dir, tool), []byte("#!/bin/sh\necho "+tool+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	args := append(slices.Clone(shell[1:]), "-c", `PATH="$1"; sleep 0; grep -q x /dev/null; :`, "sh", dir)
	out, err := exec.Command(shell[0], args...).Output()
	return err == nil && string(out) == "sleep\ngrep\n"
}

// steerBirdEach runs f once per shell of steerBirdShells, as parallel
// subtests named by the shell's base name.
func steerBirdEach(t *testing.T, f func(t *testing.T, shell []string)) {
	for _, shell := range steerBirdShells(t) {
		t.Run(filepath.Base(shell[0]), func(t *testing.T) {
			t.Parallel()
			f(t, shell)
		})
	}
}

// steerFakeAnswer is one answer of the fake GET /steer.
type steerFakeAnswer struct {
	code int
	ans  *node.SteerAnswer // body = json.Marshal(*ans) + "\n", as the node's steerWriteJSON writes it
	raw  string            // the body when ans is nil
	// kind is "" for an answer; "hangup": hijack and close (curl 52); "slow":
	// 3 s, then the answer (curl 28); "big": the body padded with 70 000
	// spaces before its newline, sent with its Content-Length (curl 63);
	// "bigchunked": no Content-Length, the answer, then spaces in flushed
	// 8 KiB chunks to 1 MiB (curl 63 from curl 8.4, 28 before).
	kind string
}

// steerAns is a full answer, as a running node gives it: Since and At set, a
// hold-down, and Inputs with a drain whose reason is `say
// "verdict":"announce"` — escaped in JSON, it shows that the script reads the
// first three fields, anchored, and nothing later in the body.
func steerAns(code int, target string, v steer.State, r steer.Reason) steerFakeAnswer {
	since := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	return steerFakeAnswer{code: code, ans: &node.SteerAnswer{
		Target: target, Verdict: v, Reason: r, Since: since, At: since.Add(time.Second),
		HoldDown: node.SteerHoldDown{Level: 1, Until: since.Add(time.Minute)},
		Inputs: &node.SteerInputs{
			Triggers: node.SteerTriggers{Drained: true},
			Probe:    steer.ClassOK,
			Gates:    node.SteerGates{GenerationLive: true, Zones: 1, DrainKnown: true},
			Drain:    &node.SteerDrain{Reason: `say "verdict":"announce"`, Since: since},
			Report:   node.SteerReport{Terminator: steer.PIDAlive, Listening: steer.TriYes, LogProgress: steer.TriYes},
		},
	}}
}

// steerRaw is an answer whose body is raw, byte for byte.
func steerRaw(code int, body string) steerFakeAnswer {
	return steerFakeAnswer{code: code, raw: body}
}

// steerServed is an answer as the fake serves it, its body built once.
type steerServed struct {
	steerFakeAnswer
	body []byte
}

// steerBirdRig runs kapkan-steer-bird against the fake /steer and the fakes
// in dir/bin. Its stdout and stderr go to dir/stdout and dir/stderr, files:
// a line the script writes is in place before it calls sleep, which a pipe
// drained by a goroutine does not promise.
type steerBirdRig struct {
	t       *testing.T
	dir     string
	srv     *httptest.Server
	cmd     *exec.Cmd
	env     map[string]string
	round   int
	fifo    int // the test's end of dir/release, open while the rig lives
	mu      sync.Mutex
	answers map[string]steerServed // by ?vip=, "" for none (the node target)
	queries []string               // every /steer request's raw query, in order
	offsets map[string]int         // what calls(), lines()… returned last
	done    chan struct{}          // closed once the script has exited
	waitErr error                  // cmd.Wait's, once done
}

// newSteerBirdRig builds a rig to run the script under shell (nil: by its
// path, its shebang). env entries override the rig's PATH=<dir>/bin:$PATH and
// STATUS_LISTEN=<the fake>; bird maps protocol → "up"/"down".
func newSteerBirdRig(t *testing.T, shell []string, env, bird map[string]string) *steerBirdRig {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("kapkan-steer-bird is a POSIX sh script")
	}
	tools := map[string]string{}
	for _, tool := range []string{"curl", "grep"} {
		path, err := exec.LookPath(tool)
		if err != nil {
			// Never a skip: the script needs curl, and the rig runs the real one.
			t.Fatalf("%s is not installed: the rig runs kapkan-steer-bird with the real %s", tool, tool)
		}
		tools[tool] = path
	}
	dir := t.TempDir()
	r := &steerBirdRig{
		t: t, dir: dir, answers: map[string]steerServed{}, offsets: map[string]int{},
		done: make(chan struct{}),
	}
	bin := filepath.Join(dir, "bin")
	for _, d := range []string{bin, filepath.Join(dir, "bird")} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for name, body := range map[string]string{
		"sleep": fmt.Sprintf(steerFakeSleep, dir, os.Getpid()),
		"curl":  fmt.Sprintf(steerFakeCurl, dir, tools["curl"]),
		"grep":  fmt.Sprintf(steerFakeGrep, dir, tools["grep"]),
		"birdc": fmt.Sprintf(steerFakeBirdc, dir),
	} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	fifo := filepath.Join(dir, "release")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	// The test's own end of the FIFO, open while the rig lives. Read-write
	// and non-blocking, so neither its open nor a write waits for the fake;
	// the fake sleep's open then finds a writer at once, and a line written
	// before that open waits in the pipe for it. Close-on-exec, so that no
	// process the test starts holds it: it closes when the test binary ends,
	// however that ends, and a fake sleep's read ends with it. Its cleanup is
	// registered before start's, so it runs after the group is killed.
	fd, err := syscall.Open(fifo, syscall.O_RDWR|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	r.fifo = fd
	t.Cleanup(func() { _ = syscall.Close(fd) })
	r.write("round", "0")
	r.setProbe(35)
	for p, s := range bird {
		r.setBird(p, s)
	}
	r.srv = httptest.NewServer(http.HandlerFunc(r.serve))
	t.Cleanup(r.srv.Close)

	r.env = map[string]string{
		"PATH":          bin + string(os.PathListSeparator) + os.Getenv("PATH"),
		"STATUS_LISTEN": r.addr(),
	}
	maps.Copy(r.env, env)
	r.setOwner(0)
	if len(shell) == 0 {
		r.cmd = exec.Command(steerBirdScript)
	} else {
		r.cmd = exec.Command(shell[0], append(slices.Clone(shell[1:]), steerBirdScript)...)
	}
	for _, name := range []string{"stdout", "stderr"} {
		f, err := os.OpenFile(filepath.Join(dir, name), os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o644)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.Close() })
		if name == "stdout" {
			r.cmd.Stdout = f
		} else {
			r.cmd.Stderr = f
		}
	}
	r.cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	steerBirdDieWithTest(r.cmd.SysProcAttr)
	r.cmd.WaitDelay = 2 * time.Second
	// Registered first, so it runs after start's kill: stderr is whole then.
	t.Cleanup(func() {
		if e := r.file("stderr"); e != "" {
			t.Errorf("kapkan-steer-bird wrote to stderr, which stays empty:\n%s", e)
		}
	})
	return r
}

// addr is the fake /steer's host:port.
func (r *steerBirdRig) addr() string { return r.srv.Listener.Addr().String() }

// serve is the fake GET /steer. It records the read, in queries and in
// events.log, before it answers.
func (r *steerBirdRig) serve(w http.ResponseWriter, req *http.Request) {
	if req.Method != http.MethodGet || req.URL.Path != "/steer" {
		http.NotFound(w, req)
		return
	}
	vip := req.URL.Query().Get("vip")
	r.mu.Lock()
	r.queries = append(r.queries, req.URL.RawQuery)
	a, ok := r.answers[vip]
	r.mu.Unlock()
	r.event("read " + req.URL.RawQuery)
	if !ok {
		key := vip
		if key == "" {
			key = steer.NodeKey
		}
		a = steerServed{body: steerErrorBody(key + " is not steered on this node")}
		a.code = http.StatusNotFound
	}
	switch a.kind {
	case "hangup":
		if c, _, err := w.(http.Hijacker).Hijack(); err == nil {
			_ = c.Close()
		}
		return
	case "slow":
		select {
		case <-time.After(3 * time.Second):
		case <-req.Context().Done(): // curl gave up
			return
		}
	case "big":
		w.Header().Set("Content-Length", strconv.Itoa(len(a.body)))
	case "bigchunked":
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(a.code)
		flush := w.(http.Flusher)
		_, _ = w.Write(bytes.TrimSuffix(a.body, []byte("\n")))
		flush.Flush()
		chunk := bytes.Repeat([]byte(" "), 8<<10)
		for range (1 << 20) / len(chunk) {
			if _, err := w.Write(chunk); err != nil {
				return
			}
			flush.Flush()
		}
		_, _ = w.Write([]byte("\n"))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(a.code)
	_, _ = w.Write(a.body)
}

// steerErrorBody is the body of a /steer answer that names no verdict, as
// the node's steerError writes it.
func steerErrorBody(msg string) []byte {
	raw, err := json.Marshal(struct {
		Error string `json:"error"`
	}{msg})
	if err != nil {
		panic(err)
	}
	return append(raw, '\n')
}

// answer makes a the fake's answer for vip ("" = no vip=, the node target)
// from the next read on.
func (r *steerBirdRig) answer(vip string, a steerFakeAnswer) {
	r.t.Helper()
	body := []byte(a.raw)
	if a.ans != nil {
		raw, err := json.Marshal(*a.ans)
		if err != nil {
			r.t.Fatal(err)
		}
		body = append(raw, '\n')
	}
	if a.kind == "big" {
		body = append(bytes.TrimSuffix(body, []byte("\n")), bytes.Repeat([]byte(" "), 70000)...)
		body = append(body, '\n')
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.answers[vip] = steerServed{steerFakeAnswer: a, body: body}
}

// forget drops vip's answer: from the next read on it is a 404
// {"error":"<vip> is not steered on this node"}, as the node answers for an
// address it does not steer.
func (r *steerBirdRig) forget(vip string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.answers, vip)
}

// event appends line to events.log, which the fake birdc appends to as well.
func (r *steerBirdRig) event(line string) {
	f, err := os.OpenFile(filepath.Join(r.dir, "events.log"), os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o644)
	if err != nil {
		return // the test that reads events.log reports what is missing
	}
	_, _ = f.WriteString(line + "\n")
	_ = f.Close()
}

// start runs the script. Its first round begins at once.
func (r *steerBirdRig) start() {
	r.t.Helper()
	for _, k := range slices.Sorted(maps.Keys(r.env)) {
		r.cmd.Env = append(r.cmd.Env, k+"="+r.env[k])
	}
	if err := r.cmd.Start(); err != nil {
		r.t.Fatalf("start kapkan-steer-bird: %v", err)
	}
	go func() {
		r.waitErr = r.cmd.Wait()
		close(r.done)
	}()
	r.t.Cleanup(func() {
		// The whole group: killing the shell alone would leave its fakes (a
		// sleep waiting on its FIFO) behind.
		_ = syscall.Kill(-r.cmd.Process.Pid, syscall.SIGKILL)
		<-r.done
	})
}

// next releases the round the script waits in (none before round 1), then
// polls `round` every 5 ms until the next one has ended: the script back in
// the fake sleep. It fails the test, with the script's stdout and stderr, when
// the script exits first or after 30 s.
func (r *steerBirdRig) next() {
	r.t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	if r.round > 0 {
		r.release()
	}
	want := r.round + 1
	for {
		n, _ := strconv.Atoi(strings.TrimSpace(r.file("round")))
		switch {
		case n == want:
			r.round = want
			return
		case n > want:
			r.t.Fatalf("round %d ended while the test waited for round %d", n, want)
		}
		select {
		case <-r.done:
			r.t.Fatalf("kapkan-steer-bird exited (%v) before round %d ended\nstdout:\n%s\nstderr:\n%s", r.waitErr, want, r.file("stdout"), r.file("stderr"))
		default:
		}
		if time.Now().After(deadline) {
			r.t.Fatalf("round %d did not end within 30 s\nstdout:\n%s\nstderr:\n%s", want, r.file("stdout"), r.file("stderr"))
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// release lets the fake sleep the script waits in return: a line on the FIFO
// it reads, written through the test's own end. The fake may not have opened
// the FIFO yet (it may still be updating `round`): the line waits in the pipe.
func (r *steerBirdRig) release() {
	r.t.Helper()
	if _, err := syscall.Write(r.fifo, []byte("go\n")); err != nil {
		r.t.Fatalf("round %d: release the fake sleep: %v", r.round, err)
	}
}

// run runs the script without lockstep, to its exit (at most 10 s), and
// returns its exit code.
func (r *steerBirdRig) run() int {
	r.t.Helper()
	r.start()
	select {
	case <-r.done:
	case <-time.After(10 * time.Second):
		r.t.Fatalf("kapkan-steer-bird did not exit within 10 s\nstdout:\n%s", r.file("stdout"))
	}
	var exit *exec.ExitError
	switch {
	case r.waitErr == nil:
		return 0
	case errors.As(r.waitErr, &exit):
		return exit.ExitCode()
	}
	r.t.Fatalf("kapkan-steer-bird: %v", r.waitErr)
	return -1
}

// file is dir/name's content, "" when it does not exist.
func (r *steerBirdRig) file(name string) string {
	raw, err := os.ReadFile(filepath.Join(r.dir, name))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		r.t.Fatal(err)
	}
	return string(raw)
}

// write replaces dir/name with body by a rename, so a fake reading it never
// sees it empty.
func (r *steerBirdRig) write(name, body string) {
	r.t.Helper()
	path := filepath.Join(r.dir, name)
	if err := os.WriteFile(path+".new", []byte(body), 0o644); err != nil {
		r.t.Fatal(err)
	}
	if err := os.Rename(path+".new", path); err != nil {
		r.t.Fatal(err)
	}
}

// fresh is the lines dir/name gained since the last fresh(name).
func (r *steerBirdRig) fresh(name string) []string {
	raw := r.file(name)
	off := r.offsets[name]
	r.offsets[name] = len(raw)
	return steerBirdSplit(raw[off:])
}

func steerBirdSplit(s string) []string {
	if s = strings.TrimSuffix(s, "\n"); s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

// calls is birdc.log's lines since the last calls(): birdc's arguments.
func (r *steerBirdRig) calls() []string { return r.fresh("birdc.log") }

// lines is the script's stdout lines since the last lines().
func (r *steerBirdRig) lines() []string { return r.fresh("stdout") }

// events is events.log since the last events(): "read <query>" (the fake
// /steer, at the request) and "birdc <args>" (the fake birdc), in the order
// they happened.
func (r *steerBirdRig) events() []string { return r.fresh("events.log") }

// probes is probe.log since the last probes(): the :443 probe's arguments.
func (r *steerBirdRig) probes() []string { return r.fresh("probe.log") }

// tables is tables.log since the last tables(): the table grep's arguments.
func (r *steerBirdRig) tables() []string { return r.fresh("tables.log") }

// reads is the raw /steer queries since the last reads().
func (r *steerBirdRig) reads() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	off := r.offsets["<reads>"]
	r.offsets["<reads>"] = len(r.queries)
	return slices.Clone(r.queries[off:])
}

// setProbe is the :443 probe's exit from the next round on (35, a TLS
// error, until set: something answers).
func (r *steerBirdRig) setProbe(rc int) { r.write("probe.rc", strconv.Itoa(rc)) }

// setTables is the table grep's exit from the next round on (1, no
// listener, until set) and what it says on stderr ("" for nothing).
func (r *steerBirdRig) setTables(rc int, stderr string) {
	r.t.Helper()
	r.write("tables.rc", strconv.Itoa(rc))
	if stderr == "" {
		if err := os.Remove(filepath.Join(r.dir, "tables.err")); err != nil && !errors.Is(err, os.ErrNotExist) {
			r.t.Fatal(err)
		}
		return
	}
	r.write("tables.err", stderr+"\n")
}

// port is STATUS_LISTEN's port: the script's default, 9102, when it is
// empty.
func (r *steerBirdRig) port() int {
	_, p, err := net.SplitHostPort(r.env["STATUS_LISTEN"])
	if err != nil {
		return 9102
	}
	port, _ := strconv.Atoi(p)
	return port
}

// setOwner is what the kernel's tables list on status_listen's port from the
// next owner read on: a LISTEN row for each uid, in order, with grep's exit 0,
// or no row and exit 1 when uids is empty. newSteerBirdRig sets one row of
// uid 0, as kapkan-edge.service (User=root) listens.
func (r *steerBirdRig) setOwner(uids ...int) {
	r.t.Helper()
	var rows strings.Builder
	for i, uid := range uids {
		// sl, local and remote address, state (0A: LISTEN), tx:rx queue,
		// timer, retransmits, uid, timeout, inode and the rest.
		fmt.Fprintf(&rows, "%4d: 0100007F:%04X 00000000:0000 0A 00000000:00000000 00:00000000 00000000 %5d        0 %d 1 0000000000000000 100 0 0 10 0\n", i, r.port(), uid, 31000+i)
	}
	rc := 0
	if len(uids) == 0 {
		rc = 1
	}
	r.write("owner.rows", rows.String())
	if err := os.Remove(filepath.Join(r.dir, "owner.err")); err != nil && !errors.Is(err, os.ErrNotExist) {
		r.t.Fatal(err)
	}
	r.write("owner.rc", strconv.Itoa(rc))
}

// setOwnerUnreadable makes the owner read fail from the next one on, as on
// tables that cannot be read: no row, stderr, and grep's exit 2.
func (r *steerBirdRig) setOwnerUnreadable(stderr string) {
	r.t.Helper()
	r.write("owner.rows", "")
	r.write("owner.err", stderr+"\n")
	r.write("owner.rc", "2")
}

// owners is owner.log since the last owners(): the owner read's arguments.
func (r *steerBirdRig) owners() []string { return r.fresh("owner.log") }

// birdState is protocol p's state in the fake bird: "up" or "down".
func (r *steerBirdRig) birdState(p string) string {
	return strings.TrimSpace(r.file(filepath.Join("bird", p)))
}

func (r *steerBirdRig) setBird(p, s string) { r.write(filepath.Join("bird", p), s) }

// birdDown takes bird's control socket away (on) or brings it back.
func (r *steerBirdRig) birdDown(on bool) {
	r.t.Helper()
	if on {
		r.write("bird.down", "")
		return
	}
	if err := os.Remove(filepath.Join(r.dir, "bird.down")); err != nil {
		r.t.Fatal(err)
	}
}

// birdOnce makes birdc's next call print reply on stderr and exit 1.
func (r *steerBirdRig) birdOnce(reply string) { r.write("birdc.once", reply+"\n") }

// barePath replaces PATH with one directory holding the real sed, tr, cut,
// cat and mv and the named fakes, and nothing else: no system directory,
// where a real birdc or curl may live.
func (r *steerBirdRig) barePath(fakes ...string) {
	r.t.Helper()
	bare := filepath.Join(r.dir, "bare")
	if err := os.Mkdir(bare, 0o755); err != nil {
		r.t.Fatal(err)
	}
	for _, tool := range []string{"sed", "tr", "cut", "cat", "mv"} {
		path, err := exec.LookPath(tool)
		if err != nil {
			r.t.Fatalf("%s is not installed", tool)
		}
		if err := os.Symlink(path, filepath.Join(bare, tool)); err != nil {
			r.t.Fatal(err)
		}
	}
	for _, fake := range fakes {
		if err := os.Symlink(filepath.Join(r.dir, "bin", fake), filepath.Join(bare, fake)); err != nil {
			r.t.Fatal(err)
		}
	}
	r.env["PATH"] = bare
}

// noBirdc fails the test when birdc ever ran.
func (r *steerBirdRig) noBirdc() {
	r.t.Helper()
	if _, err := os.Stat(filepath.Join(r.dir, "birdc.log")); !errors.Is(err, os.ErrNotExist) {
		r.t.Errorf("birdc ran (birdc.log: %v):\n%s", err, r.file("birdc.log"))
	}
}

// roundIs runs the next round and checks what it did, exactly: birdc's
// calls and the lines the script logged (none when lines is empty).
func (r *steerBirdRig) roundIs(calls []string, lines ...string) {
	r.t.Helper()
	r.next()
	steerBirdWant(r.t, fmt.Sprintf("round %d: birdc calls", r.round), r.calls(), calls...)
	steerBirdWant(r.t, fmt.Sprintf("round %d: lines", r.round), r.lines(), lines...)
}

// steerBirdWant fails the test unless got is want, line for line.
func steerBirdWant(t *testing.T, what string, got []string, want ...string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Errorf("%s:\n got %q\nwant %q", what, got, want)
	}
}

// steerStartLine is the script's first line.
func steerStartLine(dry, interval int, listen, socket, mapping string) string {
	return fmt.Sprintf(`<6>start dry=%d interval=%d status_listen=%s bird_socket=%s consumer=kapkan-steer-bird map="%s"`, dry, interval, listen, socket, mapping)
}

// The answer table: every status and body kapkan edge, a proxy or a
// stranger on status_listen can give, one a round, and what each does to
// bird. Only 200 announce and 503 withdraw or drain for the address asked
// act; everything else holds, and no answer at all holds too.
func TestSteerBirdAnswers(t *testing.T) {
	steerBirdEach(t, func(t *testing.T, shell []string) {
		const a = "192.0.2.10"
		const hold = "hold 192.0.2.10 protocol=vip1 "
		const announced = "<5>announce 192.0.2.10 protocol=vip1 reason=ok bird=enabled"
		r := newSteerBirdRig(t, shell, map[string]string{"DRY": "0", "STEER_MAP": a + "=vip1"}, map[string]string{"vip1": "down"})
		slow := steerAns(503, a, steer.StateWithdraw, steer.ReasonRefused)
		slow.kind = "slow"
		big := steerAns(200, a, steer.StateAnnounce, steer.ReasonOK)
		big.kind = "big"
		chunked := steerAns(200, a, steer.StateAnnounce, steer.ReasonOK)
		chunked.kind = "bigchunked"
		// At the bound: 64 bytes, with the edges of printable ASCII.
		reason64 := "a b]c[d^e~f|g!h#" + strings.Repeat("r", 48)
		rows := []struct {
			answer  steerFakeAnswer
			calls   []string
			line    string // "" for none
			oldCurl string // the line instead, with a curl before 8.4
		}{
			{answer: steerAns(200, a, steer.StateAnnounce, steer.ReasonOK), calls: []string{"enable vip1"}, line: announced},
			{answer: steerAns(503, a, steer.StateWithdraw, steer.ReasonRefused), calls: []string{"disable vip1"}, line: "<5>withdraw 192.0.2.10 protocol=vip1 cause=kapkan verdict=withdraw reason=refused bird=disabled"},
			{answer: steerAns(503, a, steer.StateDrain, steer.ReasonDrained), calls: []string{"disable vip1"}, line: "<6>withdraw 192.0.2.10 protocol=vip1 cause=kapkan verdict=drain reason=drained bird=already_disabled"},
			// A reason this script has never heard of still drains: the reason
			// decides nothing.
			{answer: steerAns(503, a, steer.StateDrain, "drain-h3"), calls: []string{"disable vip1"}, line: "<6>withdraw 192.0.2.10 protocol=vip1 cause=kapkan verdict=drain reason=drain-h3 bird=already_disabled"},
			{answer: steerAns(425, a, steer.StateUnknown, steer.ReasonStarting), line: "<6>" + hold + "http=425 verdict=unknown reason=starting"},
			{answer: steerRaw(404, `{"error":"steering is off on this node"}`+"\n"), line: "<4>" + hold + `http=404 msg="steering is off on this node"`},
			{answer: steerRaw(400, `{"error":"vip \"x\" is not an address"}`+"\n"), line: "<4>" + hold + `http=400 msg="vip 'x' is not an address"`},
			{answer: steerRaw(403, `{"error":"GET /steer answers readers on this box only (loopback, or the listener's own address)"}`+"\n"), line: "<4>" + hold + `http=403 msg="GET /steer answers readers on this box only (loopback, or the listener's own address)"`},
			{answer: steerRaw(500, `{"error":"the answer could not be encoded"}`+"\n"), line: "<4>" + hold + `http=500 msg="the answer could not be encoded"`},
			{answer: steerRaw(502, "<html><body><h1>502 Bad Gateway</h1></body></html>\n"), line: "<4>" + hold + "http=502 not_kapkan"},
			{answer: steerAns(200, "192.0.2.11", steer.StateAnnounce, steer.ReasonOK), line: "<4>" + hold + "http=200 target=192.0.2.11"},
			{answer: steerAns(200, a, steer.StateWithdraw, steer.ReasonRefused), line: "<4>" + hold + "http=200 verdict=withdraw not_kapkan"},
			{answer: steerAns(503, a, steer.StateAnnounce, steer.ReasonOK), line: "<4>" + hold + "http=503 verdict=announce not_kapkan"},
			{answer: steerAns(503, a, steer.StateUnknown, steer.ReasonStale), line: "<4>" + hold + "http=503 verdict=unknown not_kapkan"},
			{answer: steerRaw(200, "OK\n"), line: "<4>" + hold + "http=200 not_kapkan"},
			{answer: steerRaw(200, "")}, // the same hold as OK's: no line
			{answer: steerRaw(503, `{"error":"service unavailable"}`+"\n"), line: "<4>" + hold + `http=503 msg="service unavailable"`},
			// Target, verdict and reason are each at most 64 bytes of printable
			// ASCII, as kapkan edge's tokens are. A longer one is no answer of
			// kapkan edge's, and the line stays one line, far short of the
			// length at which journald splits it.
			{answer: steerRaw(425, `{"target":"192.0.2.10","verdict":"unknown","reason":"`+reason64+`"}`+"\n"), line: "<6>" + hold + "http=425 verdict=unknown reason=" + reason64},
			{answer: steerAns(503, a, steer.StateWithdraw, steer.Reason(strings.Repeat("r", 65))), line: "<4>" + hold + "http=503 not_kapkan"},
			{answer: steerRaw(200, `{"target":"192.0.2.10","verdict":"`+strings.Repeat("v", 65)+`","reason":"ok"}`+"\n"), line: "<4>" + hold + "http=200 not_kapkan"},
			{answer: steerRaw(503, `{"target":"`+strings.Repeat("1", 65)+`","verdict":"withdraw","reason":"refused"}`+"\n"), line: "<4>" + hold + "http=503 not_kapkan"},
			{answer: steerRaw(425, "{\"target\":\"192.0.2.10\",\"verdict\":\"unknown\",\"reason\":\"caf\xc3\xa9\"}\n"), line: "<4>" + hold + "http=425 not_kapkan"},
			// A NUL after the answer line: every sh drops it, and bash's warning
			// about it stays off stderr.
			{answer: steerRaw(425, `{"target":"192.0.2.10","verdict":"unknown","reason":"starting"}`+"\n\x00\n"), line: "<6>" + hold + "http=425 verdict=unknown reason=starting"},
			// No byte above 0x7E reaches the journal, whose journalctl would
			// print the line as a blob.
			{answer: steerRaw(404, "{\"error\":\"no caf\xc3\xa9 \xffhere\"}\n"), line: "<4>" + hold + `http=404 msg="no caf here"`},
			{answer: steerFakeAnswer{kind: "hangup"}, line: "<4>" + hold + "no_answer curl=52"},
			{answer: slow, line: "<4>" + hold + "no_answer curl=28"},
			{answer: big, line: "<4>" + hold + "no_answer curl=63"},
			{answer: steerAns(425, a, steer.StateUnknown, steer.ReasonStarting), line: "<6>" + hold + "http=425 verdict=unknown reason=starting"},
			// curl 8.4 stops a body without a Content-Length at --max-filesize;
			// before 8.4 only --limit-rate keeps it from reading 1 MiB within -m 2.
			{answer: chunked, line: "<4>" + hold + "no_answer curl=63", oldCurl: "<4>" + hold + "no_answer curl=28"},
			{answer: steerAns(200, a, steer.StateAnnounce, steer.ReasonOK), calls: []string{"enable vip1"}, line: announced},
		}
		const anonymous, named = "vip=192.0.2.10&dry=1", "vip=192.0.2.10&consumer=kapkan-steer-bird&dry=0"
		r.answer(a, rows[0].answer)
		r.start()
		for i, row := range rows {
			if i > 0 {
				r.answer(a, row.answer)
			}
			r.next()
			calls, lines := row.calls, []string(nil)
			if row.line != "" {
				lines = []string{row.line}
			}
			if i == 0 {
				calls = append([]string{"show protocols vip1"}, calls...)
				lines = append([]string{steerStartLine(0, 1, r.addr(), "default", a+"=vip1"), "<6>bird 192.0.2.10 protocol=vip1 state=down"}, lines...)
			}
			what := fmt.Sprintf("row %d", i+1)
			steerBirdWant(t, what+": birdc calls", r.calls(), calls...)
			got := r.lines()
			if row.oldCurl != "" && slices.Equal(got, []string{row.oldCurl}) {
				t.Logf("%s: %s (a curl before 8.4)", what, row.oldCurl)
			} else {
				steerBirdWant(t, what+": lines", got, lines...)
			}
			// Anonymous until an answer names the address as STEER_MAP writes
			// it, and again after an answer names another target (row 11).
			read := named
			if i == 0 || i == 11 {
				read = anonymous
			}
			steerBirdWant(t, what+": reads", r.reads(), read)
			steerBirdWant(t, what+": probes", r.probes(), steerBirdProbe)
			// Who holds status_listen's port is looked up for a definite
			// answer only.
			var owner []string
			if len(row.calls) > 0 {
				owner = []string{steerBirdOwnerRead(r.port())}
			}
			steerBirdWant(t, what+": owner reads", r.owners(), owner...)
		}
		steerBirdWant(t, "table reads (the probe never refused)", r.tables())
	})
}

// A definite answer is applied again every period, so a bird restarted or
// reconfigured under it (its protocol back to `disabled`) is healed at the
// next 200 — and never during a hold, which runs no birdc. Only changes are
// logged.
func TestSteerBirdReapplies(t *testing.T) {
	steerBirdEach(t, func(t *testing.T, shell []string) {
		const a, socket = "2001:db8::10", "/run/bird/bird.ctl"
		const announced = "<5>announce 2001:db8::10 protocol=vip6 reason=ok bird=enabled"
		enable, disable := []string{"-s " + socket + " enable vip6"}, []string{"-s " + socket + " disable vip6"}
		r := newSteerBirdRig(t, shell, map[string]string{"DRY": "0", "STEER_MAP": a + "=vip6", "BIRD_SOCKET": socket, "INTERVAL": "3"}, map[string]string{"vip6": "down"})
		r.answer(a, steerAns(200, a, steer.StateAnnounce, steer.ReasonOK))
		r.start()
		r.roundIs(append([]string{"-s " + socket + " show protocols vip6"}, enable...),
			steerStartLine(0, 3, r.addr(), socket, a+"=vip6"), "<6>bird 2001:db8::10 protocol=vip6 state=down", announced)
		r.roundIs(enable)
		r.roundIs(enable)

		// bird restarted, or reconfigured: the protocol is down again.
		r.setBird("vip6", "down")
		r.roundIs(enable, announced)
		r.roundIs(enable)

		// Reconfigured during a hold: it stays down until a definite answer.
		r.answer(a, steerAns(425, a, steer.StateUnknown, steer.ReasonStale))
		r.setBird("vip6", "down")
		r.roundIs(nil, "<6>hold 2001:db8::10 protocol=vip6 http=425 verdict=unknown reason=stale")
		r.roundIs(nil)
		if s := r.birdState("vip6"); s != "down" {
			t.Errorf("vip6 is %s after a reconfigure during a hold; want down until the next 200", s)
		}
		r.answer(a, steerAns(200, a, steer.StateAnnounce, steer.ReasonOK))
		r.roundIs(enable, announced)

		r.answer(a, steerAns(503, a, steer.StateWithdraw, steer.ReasonUnbound))
		r.roundIs(disable, "<5>withdraw 2001:db8::10 protocol=vip6 cause=kapkan verdict=withdraw reason=unbound bird=disabled")
		r.roundIs(disable)

		steerBirdWant(t, "sleep's arguments, one call a round", steerBirdSplit(r.file("sleep.log")), slices.Repeat([]string{"3"}, r.round)...)
	})
}

// No answer, or no verdict, changes nothing: kapkan edge that cannot be
// asked is never a reason to withdraw — every node of a fleet would.
func TestSteerBirdHoldsOnSilence(t *testing.T) {
	steerBirdEach(t, func(t *testing.T, shell []string) {
		const a = "192.0.2.10"
		const hold = "hold 192.0.2.10 protocol=vip1 "
		r := newSteerBirdRig(t, shell, map[string]string{"DRY": "0", "STEER_MAP": a + "=vip1"}, map[string]string{"vip1": "up"})
		r.answer(a, steerAns(200, a, steer.StateAnnounce, steer.ReasonOK))
		r.start()
		r.roundIs([]string{"show protocols vip1", "enable vip1"}, steerStartLine(0, 1, r.addr(), "default", a+"=vip1"),
			"<6>bird 192.0.2.10 protocol=vip1 state=up", "<6>announce 192.0.2.10 protocol=vip1 reason=ok bird=already_enabled")
		r.answer(a, steerFakeAnswer{kind: "hangup"})
		r.roundIs(nil, "<4>"+hold+"no_answer curl=52")
		r.roundIs(nil)
		r.answer(a, steerAns(425, a, steer.StateUnknown, steer.ReasonStale))
		r.roundIs(nil, "<6>"+hold+"http=425 verdict=unknown reason=stale")
		r.roundIs(nil)
		r.forget(a)
		r.roundIs(nil, "<4>"+hold+`http=404 msg="192.0.2.10 is not steered on this node"`)
		r.roundIs(nil)
		r.answer(a, steerRaw(503, `{"error":"service unavailable"}`+"\n"))
		r.roundIs(nil, "<4>"+hold+`http=503 msg="service unavailable"`)
		r.answer(a, steerRaw(500, `{"error":"the answer could not be encoded"}`+"\n"))
		r.roundIs(nil, "<4>"+hold+`http=500 msg="the answer could not be encoded"`)
		if s := r.birdState("vip1"); s != "up" {
			t.Errorf("vip1 is %s; nothing but a definite answer may change it", s)
		}

		// Nothing listens on status_listen at all.
		const closed = "127.0.0.1:1"
		r = newSteerBirdRig(t, shell, map[string]string{"DRY": "0", "STEER_MAP": a + "=vip1", "STATUS_LISTEN": closed}, map[string]string{"vip1": "up"})
		r.start()
		r.roundIs([]string{"show protocols vip1"}, steerStartLine(0, 1, closed, "default", a+"=vip1"),
			"<6>bird 192.0.2.10 protocol=vip1 state=up", "<4>"+hold+"no_answer curl=7")
		r.roundIs(nil)
		r.roundIs(nil)
		if s := r.birdState("vip1"); s != "up" {
			t.Errorf("vip1 is %s with status_listen closed; want up", s)
		}
	})
}

// Watch first: unless DRY is exactly 0 the script runs no birdc at all —
// not even the start's `show protocols` — logs what it would do, and tells
// kapkan edge its reads are dry.
func TestSteerBirdDry(t *testing.T) {
	steerBirdEach(t, func(t *testing.T, shell []string) {
		const a = "192.0.2.10"
		r := newSteerBirdRig(t, shell, map[string]string{"STEER_MAP": a + "=vip1"}, map[string]string{"vip1": "down"})
		r.answer(a, steerAns(200, a, steer.StateAnnounce, steer.ReasonOK))
		r.start()
		r.next()
		r.next()
		r.answer(a, steerAns(503, a, steer.StateDrain, steer.ReasonDrained))
		r.next()
		r.answer(a, steerAns(425, a, steer.StateUnknown, steer.ReasonStarting))
		r.next()
		r.setProbe(7)
		r.setTables(1, "")
		r.next()
		r.next()
		r.next()
		steerBirdWant(t, "stdout", r.lines(),
			steerStartLine(1, 1, r.addr(), "default", a+"=vip1"),
			"<5>would_announce 192.0.2.10 protocol=vip1 reason=ok",
			"<5>would_withdraw 192.0.2.10 protocol=vip1 cause=kapkan verdict=drain reason=drained",
			"<6>hold 192.0.2.10 protocol=vip1 http=425 verdict=unknown reason=starting",
			"<5>safety state=fired probe=refused listener=none periods=3",
			"<5>would_withdraw 192.0.2.10 protocol=vip1 cause=safety")
		r.noBirdc()
		steerBirdWant(t, "reads", r.reads(), append([]string{"vip=192.0.2.10&dry=1"},
			slices.Repeat([]string{"vip=192.0.2.10&consumer=kapkan-steer-bird&dry=1"}, r.round-1)...)...)

		// Only the literal 0 is live.
		for _, dry := range []string{"", "1", "yes", "false", "00", " 0"} {
			r := newSteerBirdRig(t, shell, map[string]string{"DRY": dry, "STEER_MAP": a + "=vip1"}, map[string]string{"vip1": "up"})
			r.answer(a, steerAns(503, a, steer.StateWithdraw, steer.ReasonRefused))
			r.start()
			r.next()
			steerBirdWant(t, fmt.Sprintf("DRY=%q: lines", dry), r.lines(), steerStartLine(1, 1, r.addr(), "default", a+"=vip1"),
				"<5>would_withdraw 192.0.2.10 protocol=vip1 cause=kapkan verdict=withdraw reason=refused")
			r.noBirdc()
			steerBirdWant(t, fmt.Sprintf("DRY=%q: reads", dry), r.reads(), "vip=192.0.2.10&dry=1")
		}
	})
}

// The script's own safety: :443 refused three periods in a row while the
// kernel's tables list no :443 listener disables every mapped protocol, before
// any read and whatever kapkan edge says. A refusal beside a listener (a
// firewall's REJECT on loopback) or a table that cannot be read holds, and
// starts the count again.
func TestSteerBirdSafety(t *testing.T) {
	steerBirdEach(t, func(t *testing.T, shell []string) {
		const a1, a2 = "192.0.2.10", "192.0.2.11"
		const hold2 = `<4>hold 192.0.2.11 protocol=vip2 http=404 msg="192.0.2.11 is not steered on this node"`
		tables := "-q " + steerBirdListen443 + " /proc/net/tcp"
		if _, err := os.Stat("/proc/net/tcp6"); err == nil {
			tables += " /proc/net/tcp6"
		}
		enable1 := []string{"enable vip1"}
		r := newSteerBirdRig(t, shell, map[string]string{"DRY": "0", "STEER_MAP": a1 + "=vip1 " + a2 + "=vip2"}, map[string]string{"vip1": "up", "vip2": "up"})
		r.answer(a1, steerAns(200, a1, steer.StateAnnounce, steer.ReasonOK)) // a2: none, a 404
		tableReads := 0
		round := func(probe int, calls []string, lines ...string) {
			t.Helper()
			r.setProbe(probe)
			r.roundIs(calls, lines...)
			steerBirdWant(t, fmt.Sprintf("round %d: probes", r.round), r.probes(), steerBirdProbe)
			if probe == 7 {
				steerBirdWant(t, fmt.Sprintf("round %d: table reads", r.round), r.tables(), tables)
				tableReads++
			} else {
				steerBirdWant(t, fmt.Sprintf("round %d: table reads (probe %d)", r.round, probe), r.tables())
			}
		}
		r.start()
		round(35, []string{"show protocols vip1", "show protocols vip2", "enable vip1"},
			steerStartLine(0, 1, r.addr(), "default", a1+"=vip1 "+a2+"=vip2"),
			"<6>bird 192.0.2.10 protocol=vip1 state=up", "<6>bird 192.0.2.11 protocol=vip2 state=up",
			"<6>announce 192.0.2.10 protocol=vip1 reason=ok bird=already_enabled", hold2)

		// Refused with no listener, but never three periods in a row: the
		// count ends at two.
		for _, probe := range []int{7, 7, 35, 7, 7} {
			round(probe, enable1)
		}

		// Refused while the tables list a listener: a firewall's REJECT. It
		// starts the count again, so two more refusals with no listener do
		// not fire.
		r.setTables(0, "")
		round(7, enable1, "<4>safety state=refused_with_listener")
		for range 3 {
			round(7, enable1)
		}
		r.setTables(1, "")
		round(7, enable1, "<6>safety state=clear")
		round(7, enable1)

		// Tables that cannot be read are not "no listener", and they start
		// the count again too: the two refusals above count for nothing, and
		// the block below fires on its third refusal, not on its first.
		r.setTables(2, "grep: /proc/net/tcp: Permission denied")
		round(7, enable1, `<4>safety state=tables_unreadable reply="grep: /proc/net/tcp: Permission denied"`)
		for range 3 {
			round(7, enable1)
		}

		// Three in a row: it fires on the third, for every protocol, and
		// disables them before it reads; the 200 changes nothing then.
		r.setTables(1, "")
		round(7, enable1, "<6>safety state=clear")
		round(7, enable1)
		r.events()
		round(7, []string{"disable vip1", "disable vip2"},
			"<5>safety state=fired probe=refused listener=none periods=3",
			"<5>withdraw 192.0.2.10 protocol=vip1 cause=safety bird=disabled",
			"<5>withdraw 192.0.2.11 protocol=vip2 cause=safety bird=disabled")
		steerBirdWant(t, "the round it fires: events", r.events(),
			"birdc disable vip1", "birdc disable vip2",
			"read vip=192.0.2.10&consumer=kapkan-steer-bird&dry=0", "read vip=192.0.2.11&dry=1")
		round(7, []string{"disable vip1", "disable vip2"})

		// :443 answers again.
		round(35, enable1, "<6>safety state=clear", "<5>announce 192.0.2.10 protocol=vip1 reason=ok bird=enabled", hold2)

		// It fires again (vip2 is still down: its 404 held it there). A
		// refusal beside a listener then lets go at once: kapkan edge's 200
		// applies in that same round, and the next refusal with no listener
		// starts a new count instead of firing again.
		round(7, enable1)
		round(7, enable1)
		round(7, []string{"disable vip1", "disable vip2"},
			"<5>safety state=fired probe=refused listener=none periods=3",
			"<5>withdraw 192.0.2.10 protocol=vip1 cause=safety bird=disabled",
			"<6>withdraw 192.0.2.11 protocol=vip2 cause=safety bird=already_disabled")
		r.setTables(0, "")
		round(7, enable1, "<4>safety state=refused_with_listener", "<5>announce 192.0.2.10 protocol=vip1 reason=ok bird=enabled", hold2)
		r.setTables(1, "")
		round(7, enable1, "<6>safety state=clear")
		if tableReads != 23 {
			t.Errorf("%d rounds read the tables; want 23, those whose probe was refused", tableReads)
		}
	})
}

// kapkan edge accepts and never answers in time (a wedged or stopped
// process): one read a round waits out its -m 2 and the rest hold unasked,
// so a round stays seconds long and the safety still fires on the third.
func TestSteerBirdSlowNode(t *testing.T) {
	steerBirdEach(t, func(t *testing.T, shell []string) {
		r := newSteerBirdRig(t, shell, map[string]string{"DRY": "0", "STEER_MAP": "192.0.2.10=p1 192.0.2.11=p2 192.0.2.12=p3"},
			map[string]string{"p1": "up", "p2": "up", "p3": "up"})
		for _, a := range []string{"192.0.2.10", "192.0.2.11", "192.0.2.12"} {
			slow := steerAns(200, a, steer.StateAnnounce, steer.ReasonOK)
			slow.kind = "slow"
			r.answer(a, slow)
		}
		r.setProbe(7)
		r.setTables(1, "")
		r.start()
		r.roundIs([]string{"show protocols p1", "show protocols p2", "show protocols p3"},
			steerStartLine(0, 1, r.addr(), "default", "192.0.2.10=p1 192.0.2.11=p2 192.0.2.12=p3"),
			"<6>bird 192.0.2.10 protocol=p1 state=up", "<6>bird 192.0.2.11 protocol=p2 state=up", "<6>bird 192.0.2.12 protocol=p3 state=up",
			"<4>hold 192.0.2.10 protocol=p1 no_answer curl=28",
			"<4>hold 192.0.2.11 protocol=p2 no_answer curl=28",
			"<4>hold 192.0.2.12 protocol=p3 no_answer curl=28")
		steerBirdWant(t, "round 1: reads", r.reads(), "vip=192.0.2.10&dry=1")
		r.roundIs(nil)
		steerBirdWant(t, "round 2: reads", r.reads(), "vip=192.0.2.10&dry=1")
		r.events()
		r.roundIs([]string{"disable p1", "disable p2", "disable p3"},
			"<5>safety state=fired probe=refused listener=none periods=3",
			"<5>withdraw 192.0.2.10 protocol=p1 cause=safety bird=disabled",
			"<5>withdraw 192.0.2.11 protocol=p2 cause=safety bird=disabled",
			"<5>withdraw 192.0.2.12 protocol=p3 cause=safety bird=disabled")
		steerBirdWant(t, "round 3: events", r.events(),
			"birdc disable p1", "birdc disable p2", "birdc disable p3", "read vip=192.0.2.10&dry=1")
	})
}

// Which verdict drives which protocol: the node target is read without
// vip=, each address is read once a round for every protocol it drives, and
// an answer for another spelling of the address holds and keeps the reads
// anonymous.
func TestSteerBirdTargets(t *testing.T) {
	steerBirdEach(t, func(t *testing.T, shell []string) {
		t.Run("node", func(t *testing.T) {
			r := newSteerBirdRig(t, shell, map[string]string{"DRY": "0", "STEER_MAP": "node=n4 node=n6"}, map[string]string{"n4": "down", "n6": "down"})
			r.answer("", steerAns(200, steer.NodeKey, steer.StateAnnounce, steer.ReasonOK))
			r.start()
			r.roundIs([]string{"show protocols n4", "show protocols n6", "enable n4", "enable n6"},
				steerStartLine(0, 1, r.addr(), "default", "node=n4 node=n6"),
				"<6>bird node protocol=n4 state=down", "<6>bird node protocol=n6 state=down",
				"<5>announce node protocol=n4 reason=ok bird=enabled", "<5>announce node protocol=n6 reason=ok bird=enabled")
			steerBirdWant(t, "round 1: reads", r.reads(), "dry=1")
			r.roundIs([]string{"enable n4", "enable n6"})
			steerBirdWant(t, "round 2: reads", r.reads(), "consumer=kapkan-steer-bird&dry=0")
			r.answer("", steerAns(200, "192.0.2.10", steer.StateAnnounce, steer.ReasonOK))
			r.roundIs(nil, "<4>hold node protocol=n4 http=200 target=192.0.2.10", "<4>hold node protocol=n6 http=200 target=192.0.2.10")
			steerBirdWant(t, "round 3: reads", r.reads(), "consumer=kapkan-steer-bird&dry=0")
			r.roundIs(nil)
			steerBirdWant(t, "round 4: reads", r.reads(), "dry=1")
		})
		t.Run("spelling", func(t *testing.T) {
			// kapkan edge names 2001:db8:0:0::10 as 2001:db8::10: never the
			// address STEER_MAP wrote, so never acted on, never read by name.
			const a = "2001:db8:0:0::10"
			r := newSteerBirdRig(t, shell, map[string]string{"DRY": "0", "STEER_MAP": a + "=p"}, map[string]string{"p": "up"})
			r.answer(a, steerAns(200, "2001:db8::10", steer.StateAnnounce, steer.ReasonOK))
			r.start()
			r.roundIs([]string{"show protocols p"}, steerStartLine(0, 1, r.addr(), "default", a+"=p"),
				"<6>bird 2001:db8:0:0::10 protocol=p state=up", "<4>hold 2001:db8:0:0::10 protocol=p http=200 target=2001:db8::10")
			r.roundIs(nil)
			r.roundIs(nil)
			steerBirdWant(t, "reads", r.reads(), slices.Repeat([]string{"vip=2001:db8:0:0::10&dry=1"}, 3)...)
		})
		t.Run("two", func(t *testing.T) {
			r := newSteerBirdRig(t, shell, map[string]string{"DRY": "0", "STEER_MAP": "192.0.2.10=p1 192.0.2.11=p2"}, map[string]string{"p1": "down", "p2": "up"})
			r.answer("192.0.2.10", steerAns(200, "192.0.2.10", steer.StateAnnounce, steer.ReasonOK))
			r.answer("192.0.2.11", steerAns(503, "192.0.2.11", steer.StateWithdraw, steer.ReasonRefused))
			r.start()
			r.roundIs([]string{"show protocols p1", "show protocols p2", "enable p1", "disable p2"},
				steerStartLine(0, 1, r.addr(), "default", "192.0.2.10=p1 192.0.2.11=p2"),
				"<6>bird 192.0.2.10 protocol=p1 state=down", "<6>bird 192.0.2.11 protocol=p2 state=up",
				"<5>announce 192.0.2.10 protocol=p1 reason=ok bird=enabled",
				"<5>withdraw 192.0.2.11 protocol=p2 cause=kapkan verdict=withdraw reason=refused bird=disabled")
			steerBirdWant(t, "reads", r.reads(), "vip=192.0.2.10&dry=1", "vip=192.0.2.11&dry=1")
		})
	})
}

// The script acts on an answer only while root holds status_listen's port,
// as kapkan-edge.service runs kapkan edge: the port is unprivileged, and
// while kapkan edge is stopped any local user could bind it and answer. It
// looks once a round, at the round's first definite answer and before any
// birdc. Otherwise every address holds, those after the first unasked, with
// one line naming what holds the port, and the reads go anonymous. The :443
// safety does not wait for it.
func TestSteerBirdOwner(t *testing.T) {
	steerBirdEach(t, func(t *testing.T, shell []string) {
		const a1, a2 = "192.0.2.10", "192.0.2.11"
		const named1, named2 = "vip=192.0.2.10&consumer=kapkan-steer-bird&dry=0", "vip=192.0.2.11&consumer=kapkan-steer-bird&dry=0"
		const anon1, anon2 = "vip=192.0.2.10&dry=1", "vip=192.0.2.11&dry=1"
		t.Run("live", func(t *testing.T) {
			r := newSteerBirdRig(t, shell, map[string]string{"DRY": "0", "STEER_MAP": a1 + "=vip1 " + a2 + "=vip2"}, map[string]string{"vip1": "down", "vip2": "down"})
			r.answer(a1, steerAns(200, a1, steer.StateAnnounce, steer.ReasonOK))
			r.answer(a2, steerAns(200, a2, steer.StateAnnounce, steer.ReasonOK))
			held := "<4>hold status_listen=" + r.addr() + " "
			look := steerBirdOwnerRead(r.port())
			round := func(looks int, reads, calls []string, lines ...string) {
				t.Helper()
				r.roundIs(calls, lines...)
				steerBirdWant(t, fmt.Sprintf("round %d: reads", r.round), r.reads(), reads...)
				steerBirdWant(t, fmt.Sprintf("round %d: owner reads", r.round), r.owners(), slices.Repeat([]string{look}, looks)...)
			}
			r.start()
			// Root holds it, as the rig's tables say until told otherwise: one
			// look for two answers, after the first read and before its birdc.
			round(1, []string{anon1, anon2}, []string{"show protocols vip1", "show protocols vip2", "enable vip1", "enable vip2"},
				steerStartLine(0, 1, r.addr(), "default", a1+"=vip1 "+a2+"=vip2"),
				"<6>bird 192.0.2.10 protocol=vip1 state=down", "<6>bird 192.0.2.11 protocol=vip2 state=down",
				"<5>announce 192.0.2.10 protocol=vip1 reason=ok bird=enabled", "<5>announce 192.0.2.11 protocol=vip2 reason=ok bird=enabled")
			steerBirdWant(t, "round 1: events", r.events(), "birdc show protocols vip1", "birdc show protocols vip2",
				"read "+anon1, "grep "+look, "birdc enable vip1", "read "+anon2, "birdc enable vip2")

			// Another user holds it: both hold, the second unasked, under one
			// line that the next round does not repeat.
			r.setOwner(65534)
			round(1, []string{named1}, nil, held+"owner_uid=65534 not_root")
			round(1, []string{anon1}, nil)
			// Nothing listens there, or the tables cannot be read: a hold too.
			r.setOwner()
			round(1, []string{anon1}, nil, held+"owner=none")
			r.setOwnerUnreadable("grep: /proc/net/tcp: Permission denied")
			round(1, []string{anon1}, nil, held+`tables_unreadable reply="grep: /proc/net/tcp: Permission denied"`)

			// Root beside another user: kapkan edge holds the port, and what
			// binds another address of it changes nothing.
			r.setOwner(65534, 0)
			round(1, []string{anon1, named2}, []string{"enable vip1", "enable vip2"},
				"<6>announce 192.0.2.10 protocol=vip1 reason=ok bird=already_enabled", "<6>announce 192.0.2.11 protocol=vip2 reason=ok bird=already_enabled")
			round(1, []string{named1, named2}, []string{"enable vip1", "enable vip2"})

			// kapkan edge does not answer: no look, and no line for the port.
			r.setOwner(65534)
			r.answer(a1, steerFakeAnswer{kind: "hangup"})
			round(0, []string{named1}, nil, "<4>hold 192.0.2.10 protocol=vip1 no_answer curl=52", "<4>hold 192.0.2.11 protocol=vip2 no_answer curl=52")
			round(0, []string{named1}, nil)
			for _, p := range []string{"vip1", "vip2"} {
				if s := r.birdState(p); s != "up" {
					t.Errorf("%s is %s; only root's rounds drove it, and they announced", p, s)
				}
			}
		})
		t.Run("dry", func(t *testing.T) {
			// The same look comes before a would_ line.
			r := newSteerBirdRig(t, shell, map[string]string{"STEER_MAP": a1 + "=vip1"}, nil)
			r.answer(a1, steerAns(503, a1, steer.StateDrain, steer.ReasonDrained))
			r.setOwner(1000)
			r.start()
			r.roundIs(nil, steerStartLine(1, 1, r.addr(), "default", a1+"=vip1"), "<4>hold status_listen="+r.addr()+" owner_uid=1000 not_root")
			r.roundIs(nil)
			r.setOwner(0)
			r.roundIs(nil, "<5>would_withdraw 192.0.2.10 protocol=vip1 cause=kapkan verdict=drain reason=drained")
			steerBirdWant(t, "owner reads", r.owners(), slices.Repeat([]string{steerBirdOwnerRead(r.port())}, 3)...)
			r.noBirdc()
		})
		t.Run("safety", func(t *testing.T) {
			// The :443 safety fires whoever holds status_listen's port, and its
			// round looks nothing up.
			r := newSteerBirdRig(t, shell, map[string]string{"DRY": "0", "STEER_MAP": a1 + "=vip1"}, map[string]string{"vip1": "up"})
			r.answer(a1, steerAns(200, a1, steer.StateAnnounce, steer.ReasonOK))
			r.setOwner(65534)
			r.setProbe(7)
			r.setTables(1, "")
			r.start()
			r.roundIs([]string{"show protocols vip1"}, steerStartLine(0, 1, r.addr(), "default", a1+"=vip1"),
				"<6>bird 192.0.2.10 protocol=vip1 state=up", "<4>hold status_listen="+r.addr()+" owner_uid=65534 not_root")
			r.roundIs(nil)
			r.roundIs([]string{"disable vip1"}, "<5>safety state=fired probe=refused listener=none periods=3",
				"<5>withdraw 192.0.2.10 protocol=vip1 cause=safety bird=disabled")
			look := steerBirdOwnerRead(r.port())
			steerBirdWant(t, "owner reads", r.owners(), look, look)
		})
	})
}

// At start the script reads bird's state and changes nothing; a bird that is
// not up yet, or goes down mid-command, is a warning and never a reason to
// stop (exit 78 would stop the unit for good).
func TestSteerBirdStart(t *testing.T) {
	steerBirdEach(t, func(t *testing.T, shell []string) {
		const a = "192.0.2.10"
		start := func(r *steerBirdRig) string { return steerStartLine(0, 1, r.addr(), "default", a+"=vip1") }
		env := map[string]string{"DRY": "0", "STEER_MAP": a + "=vip1"}
		t.Run("hold", func(t *testing.T) {
			r := newSteerBirdRig(t, shell, env, map[string]string{"vip1": "up"})
			r.answer(a, steerAns(425, a, steer.StateUnknown, steer.ReasonStarting))
			r.start()
			r.roundIs([]string{"show protocols vip1"}, start(r), "<6>bird 192.0.2.10 protocol=vip1 state=up",
				"<6>hold 192.0.2.10 protocol=vip1 http=425 verdict=unknown reason=starting")
			r.roundIs(nil)
			r.roundIs(nil)
			if s := r.birdState("vip1"); s != "up" {
				t.Errorf("vip1 is %s; the start changes nothing", s)
			}
		})
		t.Run("bird down", func(t *testing.T) {
			const unable = "Unable to connect to server control socket (/run/bird/bird.ctl): No such file or directory"
			r := newSteerBirdRig(t, shell, env, map[string]string{"vip1": "up"})
			r.birdDown(true)
			r.answer(a, steerAns(200, a, steer.StateAnnounce, steer.ReasonOK))
			r.start()
			r.roundIs([]string{"show protocols vip1", "enable vip1"}, start(r),
				`<4>bird 192.0.2.10 protocol=vip1 state=unknown reply="`+unable+`"`,
				`<3>error 192.0.2.10 protocol=vip1 birdc=enable exit=1 reply="`+unable+`"`)
			r.roundIs([]string{"enable vip1"})
			r.birdDown(false)
			r.setBird("vip1", "down")
			r.roundIs([]string{"enable vip1"}, "<5>announce 192.0.2.10 protocol=vip1 reason=ok bird=enabled")
		})
		t.Run("closed mid-command", func(t *testing.T) {
			r := newSteerBirdRig(t, shell, env, map[string]string{"vip1": "down"})
			r.birdOnce("BIRD 2.17.6 ready.\nConnection closed by server")
			r.answer(a, steerAns(200, a, steer.StateAnnounce, steer.ReasonOK))
			r.start()
			r.roundIs([]string{"show protocols vip1", "enable vip1"}, start(r),
				`<4>bird 192.0.2.10 protocol=vip1 state=unknown reply="Connection closed by server"`,
				"<5>announce 192.0.2.10 protocol=vip1 reason=ok bird=enabled")
		})
		t.Run("does not exist", func(t *testing.T) {
			// bird's reply for a protocol whose instance is gone, as while it
			// shuts down: it starts with the name, and it is no state row.
			r := newSteerBirdRig(t, shell, env, map[string]string{"vip1": "down"})
			r.birdOnce("BIRD 2.17.6 ready.\nvip1 does not exist")
			r.answer(a, steerAns(200, a, steer.StateAnnounce, steer.ReasonOK))
			r.start()
			r.roundIs([]string{"show protocols vip1", "enable vip1"}, start(r),
				`<4>bird 192.0.2.10 protocol=vip1 state=unknown reply="vip1 does not exist"`,
				"<5>announce 192.0.2.10 protocol=vip1 reason=ok bird=enabled")
		})
	})
}

// A configuration the script cannot run as written stops it with one
// `config:` line and exit 78, which its unit does not restart — and nothing
// in it ever reaches birdc but the start's `show protocols`.
func TestSteerBirdConfig(t *testing.T) {
	const respelled = " is not written as kapkan edge names it (kapkan edge -check lists its targets)"
	const everything = ": all is bird's word for every protocol; map the one protocol that exports this address"
	listenBad := func(v string) string {
		return "STATUS_LISTEN=" + v + ": not host:port with an IP address; write the IP address kapkan edge listens on (127.0.0.1 for localhost)"
	}
	var pairs []string
	for i := 1; i <= 65; i++ {
		pairs = append(pairs, fmt.Sprintf("192.0.2.%d=p%d", i, i))
	}
	rows := []struct {
		name string
		env  map[string]string
		bare []string // non-nil: PATH is barePath(bare...)
		line string
	}{
		{"no STEER_MAP", nil, nil, "STEER_MAP is empty: map each steered address to its bird protocol in /etc/kapkan/steer.env"},
		{"no protocol", map[string]string{"STEER_MAP": "192.0.2.10"}, nil, "STEER_MAP: 192.0.2.10 is not ADDRESS=PROTOCOL"},
		{"protocol with a dash", map[string]string{"STEER_MAP": "192.0.2.10=a-b"}, nil, "STEER_MAP: a-b is not a bird protocol name"},
		{"protocol with a digit first", map[string]string{"STEER_MAP": "192.0.2.10=1p"}, nil, "STEER_MAP: 1p is not a bird protocol name"},
		{"all, dry, no birdc", map[string]string{"STEER_MAP": "node=all"}, []string{"curl", "grep", "sleep"}, "STEER_MAP: node=all" + everything},
		{"ALL, live", map[string]string{"STEER_MAP": "192.0.2.10=ALL", "DRY": "0"}, nil, "STEER_MAP: 192.0.2.10=ALL" + everything},
		{"a protocol twice", map[string]string{"STEER_MAP": "192.0.2.10=p 192.0.2.11=p"}, nil, "STEER_MAP names protocol p twice"},
		{"node beside an address", map[string]string{"STEER_MAP": "node=p 192.0.2.11=q"}, nil, "STEER_MAP maps node beside addresses: kapkan edge answers for its steering.vips, or for the node when it lists none"},
		{"a prefix", map[string]string{"STEER_MAP": "192.0.2.0/24=p"}, nil, "STEER_MAP: 192.0.2.0/24 is neither an address nor node"},
		{"not an address", map[string]string{"STEER_MAP": "192.0.2.1a=p"}, nil, "STEER_MAP: 192.0.2.1a is neither an address nor node"},
		{"uppercase IPv6", map[string]string{"STEER_MAP": "2001:DB8::10=p"}, nil, "STEER_MAP: 2001:DB8::10" + respelled},
		{"a leading zero", map[string]string{"STEER_MAP": "2001:0db8::10=p"}, nil, "STEER_MAP: 2001:0db8::10" + respelled},
		{"a leading zero first", map[string]string{"STEER_MAP": "0001:db8::10=p"}, nil, "STEER_MAP: 0001:db8::10" + respelled},
		{"a mapped IPv4 address", map[string]string{"STEER_MAP": "::ffff:192.0.2.10=p"}, nil, "STEER_MAP: ::ffff:192.0.2.10" + respelled},
		{"an IPv4 leading zero", map[string]string{"STEER_MAP": "192.0.2.010=p"}, nil, "STEER_MAP: 192.0.2.010" + respelled},
		{"an IPv4 number over 255", map[string]string{"STEER_MAP": "192.0.2.256=p"}, nil, "STEER_MAP: 192.0.2.256 is neither an address nor node"},
		{"65 pairs", map[string]string{"STEER_MAP": strings.Join(pairs, " ")}, nil, "STEER_MAP maps more than 64 pairs"},
		{"INTERVAL 0.5", map[string]string{"STEER_MAP": "node=p", "INTERVAL": "0.5"}, nil, "INTERVAL=0.5: a whole number of seconds, 1 to 10"},
		{"INTERVAL 11", map[string]string{"STEER_MAP": "node=p", "INTERVAL": "11"}, nil, "INTERVAL=11: a whole number of seconds, 1 to 10"},
		{"INTERVAL 01", map[string]string{"STEER_MAP": "node=p", "INTERVAL": "01"}, nil, "INTERVAL=01: a whole number of seconds, 1 to 10"},
		{"STATUS_LISTEN without a port", map[string]string{"STEER_MAP": "node=p", "STATUS_LISTEN": "127.0.0.1"}, nil, listenBad("127.0.0.1")},
		{"STATUS_LISTEN port 99999", map[string]string{"STEER_MAP": "node=p", "STATUS_LISTEN": "127.0.0.1:99999"}, nil, listenBad("127.0.0.1:99999")},
		{"STATUS_LISTEN a URL", map[string]string{"STEER_MAP": "node=p", "STATUS_LISTEN": "http://127.0.0.1:9102"}, nil, listenBad("http://127.0.0.1:9102")},
		// An IP address, never a name: kapkan edge listens on one address of
		// a name, and curl may try another first, where anyone may listen.
		{"STATUS_LISTEN a bare port", map[string]string{"STEER_MAP": "node=p", "STATUS_LISTEN": "9102"}, nil, listenBad("9102")},
		{"STATUS_LISTEN localhost", map[string]string{"STEER_MAP": "node=p", "STATUS_LISTEN": "localhost:9102"}, nil, listenBad("localhost:9102")},
		{"STATUS_LISTEN a host name", map[string]string{"STEER_MAP": "node=p", "STATUS_LISTEN": "edge1:9102"}, nil, listenBad("edge1:9102")},
		{"STATUS_LISTEN IPv4 in brackets", map[string]string{"STEER_MAP": "node=p", "STATUS_LISTEN": "[192.0.2.1]:9102"}, nil, listenBad("[192.0.2.1]:9102")},
		{"BIRD_SOCKET relative", map[string]string{"STEER_MAP": "node=p", "BIRD_SOCKET": "run/bird.ctl"}, nil, "BIRD_SOCKET=run/bird.ctl: an absolute path without blanks"},
		{"live without birdc", map[string]string{"STEER_MAP": "node=p", "DRY": "0"}, []string{"curl", "grep", "sleep"}, "birdc is not installed: install bird2, or set DRY=1"},
		{"no curl", map[string]string{"STEER_MAP": "node=p"}, []string{"birdc", "grep", "sleep"}, "curl is not installed"},
		{"bird has no such protocol", map[string]string{"STEER_MAP": "node=p", "DRY": "0"}, nil, "bird has no protocol p (STEER_MAP node=p): syntax error, unexpected CF_SYM_UNDEFINED, expecting END or CF_SYM_KNOWN or TEXT or ALL"},
		{"a symbol that is not a protocol", map[string]string{"STEER_MAP": "192.0.2.10=master4", "DRY": "0"}, nil, "bird has no protocol master4 (STEER_MAP 192.0.2.10=master4): Protocol name required"},
	}
	for i, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			shell := []string{"/bin/sh"}
			if i == 0 {
				shell = nil // by its path: the exec bit and the shebang
			}
			r := newSteerBirdRig(t, shell, row.env, nil)
			if row.bare != nil {
				r.barePath(row.bare...)
			}
			if code := r.run(); code != 78 {
				t.Fatalf("exit %d, want 78; stdout:\n%s", code, r.file("stdout"))
			}
			config := "<3>config: " + row.line
			if p, ok := strings.CutPrefix(row.line, "bird has no protocol "); ok {
				// bird itself refused the name, at the start's read.
				p, _, _ = strings.Cut(p, " ")
				steerBirdWant(t, "lines", r.lines(), steerStartLine(0, 1, r.addr(), "default", row.env["STEER_MAP"]), config)
				steerBirdWant(t, "birdc calls", r.calls(), "show protocols "+p)
				return
			}
			steerBirdWant(t, "lines", r.lines(), config)
			r.noBirdc()
		})
	}
	t.Run("bird says the name is not a protocol", func(t *testing.T) {
		// bird's other refusal that starts with the name: still a
		// configuration error, not a state row.
		r := newSteerBirdRig(t, []string{"/bin/sh"}, map[string]string{"DRY": "0", "STEER_MAP": "192.0.2.10=vip1"}, nil)
		r.birdOnce("BIRD 2.17.6 ready.\nvip1 is not a protocol")
		if code := r.run(); code != 78 {
			t.Fatalf("exit %d, want 78; stdout:\n%s", code, r.file("stdout"))
		}
		steerBirdWant(t, "lines", r.lines(), steerStartLine(0, 1, r.addr(), "default", "192.0.2.10=vip1"),
			"<3>config: bird has no protocol vip1 (STEER_MAP 192.0.2.10=vip1): vip1 is not a protocol")
		steerBirdWant(t, "birdc calls", r.calls(), "show protocols vip1")
	})
	t.Run("dry without birdc", func(t *testing.T) {
		r := newSteerBirdRig(t, []string{"/bin/sh"}, map[string]string{"DRY": "1", "STEER_MAP": "node=p"}, nil)
		r.barePath("curl", "grep", "sleep")
		r.answer("", steerAns(200, steer.NodeKey, steer.StateAnnounce, steer.ReasonOK))
		r.start()
		r.roundIs(nil, steerStartLine(1, 1, r.addr(), "default", "node=p"), "<5>would_announce node protocol=p reason=ok")
	})
	t.Run("STATUS_LISTEN an IP address", func(t *testing.T) {
		// A wildcard address is read on 127.0.0.1, where the fake listens.
		for _, spelling := range []string{"0.0.0.0:%s", "[::]:%s", ":%s"} {
			r := newSteerBirdRig(t, []string{"/bin/sh"}, map[string]string{"STEER_MAP": "node=p"}, nil)
			_, port, err := net.SplitHostPort(r.addr())
			if err != nil {
				t.Fatal(err)
			}
			r.env["STATUS_LISTEN"] = fmt.Sprintf(spelling, port)
			r.answer("", steerAns(200, steer.NodeKey, steer.StateAnnounce, steer.ReasonOK))
			r.start()
			r.roundIs(nil, steerStartLine(1, 1, r.addr(), "default", "node=p"), "<5>would_announce node protocol=p reason=ok")
		}
		// An IPv6 address in brackets is read as written. Nothing listens
		// there, whether or not the box has IPv6: no answer, and a hold.
		r := newSteerBirdRig(t, []string{"/bin/sh"}, map[string]string{"STEER_MAP": "node=p", "STATUS_LISTEN": "[::1]:1"}, nil)
		r.start()
		r.next()
		if got := r.lines(); len(got) != 2 || got[0] != steerStartLine(1, 1, "[::1]:1", "default", "node=p") ||
			!strings.HasPrefix(got[1], "<4>hold node protocol=p no_answer curl=") {
			t.Errorf("STATUS_LISTEN=[::1]:1: lines %q, want the start line and a hold for no answer", got)
		}
	})
}

// steerUnit is a systemd unit file: section → key → its assignments, in
// order.
type steerUnit map[string]map[string][]string

// parseSteerUnit reads a unit file as systemd does, for what the tests ask:
// [Section] headers, key=value lines, # and ; comments, a trailing
// backslash continuing a line.
func parseSteerUnit(raw string) (steerUnit, error) {
	u := steerUnit{}
	section, pending := "", ""
	for n, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if pending == "" && (line == "" || line[0] == '#' || line[0] == ';') {
			continue
		}
		if l, ok := strings.CutSuffix(line, `\`); ok {
			pending += l + " "
			continue
		}
		line, pending = pending+line, ""
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = line[1 : len(line)-1]
			if u[section] == nil {
				u[section] = map[string][]string{}
			}
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok || section == "" {
			return nil, fmt.Errorf("line %d: %q is not key=value in a section", n+1, line)
		}
		key = strings.TrimSpace(key)
		u[section][key] = append(u[section][key], strings.TrimSpace(value))
	}
	return u, nil
}

// words is a list setting's words, its assignments combined, an empty one
// resetting the list (as systemd reads After=, RestrictAddressFamilies=…).
func (u steerUnit) words(section, key string) []string {
	var words []string
	for _, v := range u[section][key] {
		if v == "" {
			words = nil
			continue
		}
		words = append(words, strings.Fields(v)...)
	}
	return words
}

// The unit's choices that the script's safety and restarts rest on.
func TestSteerBirdUnit(t *testing.T) {
	raw, err := os.ReadFile("../../deploy/kapkan-steer-bird.service")
	if err != nil {
		t.Fatal(err)
	}
	u, err := parseSteerUnit(string(raw))
	if err != nil {
		t.Fatalf("kapkan-steer-bird.service: %v", err)
	}
	for _, c := range []struct{ section, key, want string }{
		{"Service", "ExecStart", "/usr/local/bin/kapkan-steer-bird"},
		{"Service", "EnvironmentFile", "-/etc/kapkan/steer.env"},
		// Not on-failure: the script exits only on a configuration error, and
		// a consumer that is not running drives nothing, its safety included.
		{"Service", "Restart", "always"},
		{"Unit", "StartLimitIntervalSec", "0"},
		{"Service", "User", "root"},
	} {
		if got := u[c.section][c.key]; !slices.Equal(got, []string{c.want}) {
			t.Errorf("[%s] %s=%q, want %s=%s", c.section, c.key, got, c.key, c.want)
		}
	}
	sets := []struct {
		section, key string
		want         []string
	}{
		// 78: a configuration error; 203: systemd could not execute the
		// script (the package removed), which would otherwise fail every 2 s.
		{"Service", "RestartPreventExitStatus", []string{"203", "78"}},
		// birdc's 0660 socket, owned by bird's user, and nothing else.
		{"Service", "CapabilityBoundingSet", []string{"CAP_DAC_OVERRIDE"}},
		// The safety reads /proc/net/tcp, never netlink; the reads and the
		// probe need IPv4 and IPv6, birdc a Unix socket.
		{"Service", "RestrictAddressFamilies", []string{"AF_INET", "AF_INET6", "AF_UNIX"}},
	}
	for _, s := range sets {
		got := slices.Sorted(slices.Values(u.words(s.section, s.key)))
		if !slices.Equal(got, s.want) {
			t.Errorf("[%s] %s is %q, want exactly %q", s.section, s.key, got, s.want)
		}
	}
	after := u.words("Unit", "After")
	for _, want := range []string{"kapkan-edge.service", "bird.service"} {
		if !slices.Contains(after, want) {
			t.Errorf("[Unit] After=%q lacks %s: at shutdown the consumer stops before it", after, want)
		}
	}
	// Requires= and its kin would stop the consumer, and its safety, with
	// kapkan edge or bird; a network namespace of its own sees nothing on
	// :443 (the safety withdraws everything), and ProcSubset=pid hides
	// /proc/net (the safety holds forever, and so does every address).
	for _, key := range []string{"Wants", "Requires", "BindsTo", "PartOf", "Requisite", "PrivateNetwork", "NetworkNamespacePath", "JoinsNamespaceOf", "IPAddressDeny", "ProcSubset"} {
		for section, keys := range u {
			if v, ok := keys[key]; ok {
				t.Errorf("[%s] %s=%q: the unit must not set it", section, key, v)
			}
		}
	}
	// ExecStart is where the packages put the script.
	rc := readReleaseConfig(t, filepath.Join("..", "..", ".."))
	for _, p := range rc.NFPMs {
		i := slices.IndexFunc(p.Contents, func(c shippedFile) bool { return c.Src == "engine/deploy/kapkan-steer-bird" })
		if i < 0 {
			t.Errorf("nfpm %q does not ship engine/deploy/kapkan-steer-bird", p.ID)
			continue
		}
		if execStart := u["Service"]["ExecStart"]; !slices.Equal(execStart, []string{p.Contents[i].Dst}) {
			t.Errorf("ExecStart=%q, but nfpm %q installs the script as %s", execStart, p.ID, p.Contents[i].Dst)
		}
	}
}

// The shipped example watches first and maps nothing: copied as it is, the
// consumer drives no bird and refuses to start until STEER_MAP is set.
func TestSteerBirdExample(t *testing.T) {
	raw, err := os.ReadFile("../../deploy/steer.example.env")
	if err != nil {
		t.Fatal(err)
	}
	env := map[string]string{}
	var set []string
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			t.Fatalf("steer.example.env: %q is neither a comment nor an assignment", line)
		}
		env[key] = strings.Trim(value, `"`)
		set = append(set, line)
	}
	steerBirdWant(t, "steer.example.env's assignments", set, "DRY=1")
	for _, key := range []string{"STEER_MAP", "STATUS_LISTEN", "INTERVAL", "BIRD_SOCKET"} {
		if !slices.ContainsFunc(strings.Split(string(raw), "\n"), func(l string) bool { return strings.HasPrefix(l, "#"+key+"=") }) {
			t.Errorf("steer.example.env shows no #%s= line", key)
		}
	}
	steerBirdEach(t, func(t *testing.T, shell []string) {
		vars := maps.Clone(env)
		vars["STEER_MAP"] = "node=p"
		vars["STATUS_LISTEN"] = "" // the script's default, as with the example
		r := newSteerBirdRig(t, shell, vars, map[string]string{"p": "down"})
		r.start()
		r.next()
		lines := r.lines()
		if want := steerStartLine(1, 1, "127.0.0.1:9102", "default", "node=p"); len(lines) == 0 || lines[0] != want {
			t.Errorf("with the example's settings the script starts with %q, want %q", lines, want)
		}
		r.noBirdc()
	})
}

// kapkan-steer-bird reads GET /steer's body by its first three fields, in
// SteerAnswer's declaration order.
func TestSteerAnswerWireOrder(t *testing.T) {
	at := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	a := node.SteerAnswer{
		Target: "192.0.2.10", Verdict: steer.StateAnnounce, Reason: steer.ReasonOK,
		Since: at, RejoinAt: at.Add(time.Minute), Warning: steer.ReasonNoZones, At: at.Add(time.Second),
		HoldDown: node.SteerHoldDown{Level: 2, Until: at.Add(time.Hour)},
		Inputs: &node.SteerInputs{
			Triggers: node.SteerTriggers{Refused: true, NotTLS: true, Unbound: true, Drained: true},
			Probe:    steer.ClassOK,
			Gates:    node.SteerGates{GenerationLive: true, Zones: 3, DrainKnown: true},
			Drain:    &node.SteerDrain{Reason: "maintenance", Since: at},
			Report: node.SteerReport{
				Terminator: steer.PIDAlive, Frozen: true, Listening: steer.TriYes, LogProgress: steer.TriNo,
				ProbeError: "probe", ProcError: "proc", DrainError: "drain",
			},
		},
		Readers: []node.SteerReader{{Consumer: "kapkan-steer-bird", Dry: true, At: at, Verdict: steer.StateAnnounce, Since: at}},
	}
	// Every field set: one left zero could be omitted ahead of target here
	// and not on the wire.
	v := reflect.ValueOf(a)
	for i := range v.NumField() {
		if v.Field(i).IsZero() {
			t.Fatalf("set SteerAnswer.%s in this test too: a zero field is omitted, and its place in the body goes unchecked", v.Type().Field(i).Name)
		}
	}
	raw, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	const prefix = `{"target":"192.0.2.10","verdict":"announce","reason":"ok",`
	if !strings.HasPrefix(string(raw), prefix) {
		t.Fatalf("kapkan-steer-bird reads target, verdict and reason as the first three fields of GET /steer's body; reordered, every shipped consumer holds and drives nothing\n got %s\nwant the prefix %s", raw, prefix)
	}
}

// The script against a running kapkan edge, paced by the real sleep: it
// announces, a drain with -wait -consumer kapkan-steer-bird returns once the
// script has read it and bird follows, the undrain likewise, and with the
// node stopped it holds.
func TestSteerBirdAgainstARealNode(t *testing.T) {
	cfg, listen, logs, stop := startSteeringNode(t)
	r := newSteerBirdRig(t, []string{"/bin/sh"}, map[string]string{"DRY": "0", "STEER_MAP": "node=kapkan_node", "STATUS_LISTEN": listen},
		map[string]string{"kapkan_node": "down"})
	// No lockstep: the real `sleep 1` paces it, through a wrapper that kills
	// the script's process group once this test binary is gone. A timeout's
	// panic, a ^C or a kill runs no cleanup, and an orphan then dies within
	// one period (on Linux at once: steerBirdDieWithTest). The probe answers
	// 35, so the safety reads no table.
	realSleep, err := exec.LookPath("sleep")
	if err != nil {
		t.Fatal(err)
	}
	wrapper := fmt.Sprintf("#!/bin/sh\nkill -0 %d 2>/dev/null || kill -KILL 0\nexec %q \"$@\"\n", os.Getpid(), realSleep)
	if err := os.WriteFile(filepath.Join(r.dir, "bin", "sleep"), []byte(wrapper), 0o755); err != nil {
		t.Fatal(err)
	}
	// The node runs in this test binary, as the user running the test, and
	// kapkan-edge.service runs it as root: the rig's fake grep answers the
	// look at who holds status_listen's port with its default, one row of
	// uid 0, as the kernel's tables list the unit's listener.
	r.start()
	fail := func(format string, args ...any) {
		t.Helper()
		t.Fatalf(format+"\nkapkan-steer-bird's stdout:\n%s\nthe node's log:\n%s", append(args, r.file("stdout"), logs.String())...)
	}
	waitBird := func(want string, within time.Duration) {
		t.Helper()
		for deadline := time.Now().Add(within); r.birdState("kapkan_node") != want; time.Sleep(50 * time.Millisecond) {
			if time.Now().After(deadline) {
				fail("kapkan_node is not %s within %v", want, within)
			}
		}
	}

	t0 := time.Now()
	waitBird("up", 20*time.Second)
	t.Logf("announced %v after the start", time.Since(t0).Round(time.Millisecond))
	if len(r.owners()) == 0 {
		fail("kapkan_node is up, and the script never looked who holds status_listen's port")
	}
	// The first read after a start is anonymous; the reads go by the name
	// from the first answer that names the node.
	var st node.Status
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		var err error
		if st, err = readHealthz(listen); err == nil && st.Steering != nil && st.Steering.Consumer != nil &&
			st.Steering.Consumer.Consumer == "kapkan-steer-bird" && !st.Steering.Consumer.Dry {
			break
		}
		if time.Now().After(deadline) {
			fail("/healthz never named kapkan-steer-bird, live, as the reader: %+v (%v)", st.Steering, err)
		}
	}

	code, errOut := runEdgeCLI(t, "-config", cfg, "-s", "drain", "-reason", "it", "-wait", "-consumer", "kapkan-steer-bird")
	if code != exitOK || !strings.Contains(errOut, "kapkan edge: node: drain read by kapkan-steer-bird at ") {
		fail("-s drain -wait -consumer kapkan-steer-bird: code=%d stderr=%q", code, errOut)
	}
	waitBird("down", 3*time.Second)
	code, errOut = runEdgeCLI(t, "-config", cfg, "-s", "undrain", "-wait", "-consumer", "kapkan-steer-bird")
	if code != exitOK || !strings.Contains(errOut, "kapkan edge: node: announce read by kapkan-steer-bird at ") {
		fail("-s undrain -wait -consumer kapkan-steer-bird: code=%d stderr=%q", code, errOut)
	}
	waitBird("up", 3*time.Second)

	// The node stops: no answer, so a hold, and bird left as it is. A read
	// answered just before the stop may still be applied, so the count of
	// birdc's calls starts at the first hold.
	stop()
	const hold = "<4>hold node protocol=kapkan_node no_answer curl=7"
	for deadline := time.Now().Add(5 * time.Second); !strings.Contains(r.file("stdout"), hold); time.Sleep(50 * time.Millisecond) {
		if time.Now().After(deadline) {
			fail("no %q after the node stopped", hold)
		}
	}
	before := r.file("birdc.log")
	time.Sleep(4 * time.Second)
	if after := r.file("birdc.log"); after != before {
		fail("birdc ran with the node stopped: %q", strings.TrimPrefix(after, before))
	}
	if s := r.birdState("kapkan_node"); s != "up" {
		fail("kapkan_node is %s with the node stopped; want up", s)
	}
	if e := r.file("stderr"); e != "" {
		fail("kapkan-steer-bird's stderr: %q", e)
	}
}
