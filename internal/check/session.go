package check

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/Mrutyunjaya98Gouda/provefire/internal/agent"
)

// session is a conversation with one agent.
type session struct {
	cmd     *exec.Cmd
	in      io.WriteCloser
	replies chan reply
	stderr  *tailBuffer
	hello   agent.Hello
	// ahead is how far the machine's clock is ahead of this one.
	ahead time.Duration
}

type reply struct {
	line []byte
	err  error
}

type tailBuffer struct {
	mu sync.Mutex
	b  []byte
}

func (t *tailBuffer) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.b = append(t.b, p...)
	if len(t.b) > 2000 {
		t.b = t.b[len(t.b)-2000:]
	}
	return len(p), nil
}

func (t *tailBuffer) String() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return strings.TrimSpace(string(t.b))
}

const helloTimeout = 30 * time.Second

func dial(ctx context.Context, command []string) (*session, error) {
	s := &session{cmd: exec.Command(command[0], command[1:]...), replies: make(chan reply), stderr: &tailBuffer{}}
	s.cmd.Stderr = s.stderr
	var err error
	if s.in, err = s.cmd.StdinPipe(); err != nil {
		return nil, err
	}
	out, err := s.cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	before := time.Now()
	if err := s.cmd.Start(); err != nil {
		return nil, err
	}
	go func() {
		defer close(s.replies)
		sc := bufio.NewScanner(out)
		sc.Buffer(make([]byte, 64<<10), 64<<20)
		for sc.Scan() {
			s.replies <- reply{line: append([]byte(nil), sc.Bytes()...)}
		}
		if err := sc.Err(); err != nil {
			s.replies <- reply{err: err}
		}
	}()
	hctx, cancel := context.WithTimeout(ctx, helloTimeout)
	defer cancel()
	if err := s.read(hctx, &s.hello); err != nil {
		s.close()
		return nil, fmt.Errorf("the agent did not start: %w", err)
	}
	after := time.Now()
	if s.hello.Protocol != agent.Protocol {
		s.close()
		return nil, fmt.Errorf("the agent speaks protocol %d, this program %d. Install the same version", s.hello.Protocol, agent.Protocol)
	}
	// The agent answered between before and after. Only a difference beyond
	// both ends is a wrong clock.
	switch {
	case s.hello.Time.After(after):
		s.ahead = s.hello.Time.Sub(after)
	case s.hello.Time.Before(before):
		s.ahead = s.hello.Time.Sub(before)
	}
	return s, nil
}

func (s *session) read(ctx context.Context, v any) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case r, ok := <-s.replies:
		if !ok {
			if text := s.stderr.String(); text != "" {
				return errors.New("the agent ended: " + text)
			}
			return errors.New("the agent ended")
		}
		if r.err != nil {
			return r.err
		}
		if err := json.Unmarshal(r.line, v); err != nil {
			return fmt.Errorf("the agent did not answer in JSON: %w", err)
		}
		return nil
	}
}

func (s *session) ask(ctx context.Context, q agent.Request) (agent.Reply, error) {
	b, err := json.Marshal(q)
	if err != nil {
		return agent.Reply{}, err
	}
	if _, err := s.in.Write(append(b, '\n')); err != nil {
		return agent.Reply{}, err
	}
	var a agent.Reply
	if err := s.read(ctx, &a); err != nil {
		return a, err
	}
	if a.Error != "" {
		return a, errors.New(a.Error)
	}
	return a, nil
}

// close ends the input. The agent then cleans up and exits. It gets time for
// that before it is killed.
func (s *session) close() {
	s.in.Close()
	timer := time.AfterFunc(20*time.Second, func() { _ = s.cmd.Process.Kill() })
	defer timer.Stop()
	for range s.replies {
	}
	_ = s.cmd.Wait()
}
