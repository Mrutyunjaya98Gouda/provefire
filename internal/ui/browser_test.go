//go:build linux

package ui

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Mrutyunjaya98Gouda/provefire/internal/agent"
	"github.com/Mrutyunjaya98Gouda/provefire/internal/check"
)

// chrome drives a real browser through its own pipe, without other programs.
type chrome struct {
	t    *testing.T
	in   *os.File
	out  *bufio.Reader
	id   int
	mu   sync.Mutex
	errs []string
}

// tab is one page of the browser.
type tab struct {
	*chrome
	session string
}

func browser(t *testing.T) *chrome {
	t.Helper()
	var program string
	for _, p := range []string{os.Getenv("PROVEFIRE_TEST_BROWSER"), "google-chrome", "chromium", "/opt/pw-browsers/chromium"} {
		if found, err := exec.LookPath(p); p != "" && err == nil {
			program = found
			break
		}
	}
	if program == "" {
		if os.Getenv("PROVEFIRE_TEST_BROWSER") != "" {
			t.Fatal("the browser is missing")
		}
		t.Skip("no Chrome or Chromium here")
	}
	inRead, in, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	out, outWrite, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	profile, err := os.MkdirTemp("", "provefire-browser")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(program, "--headless", "--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage", "--no-first-run", "--no-proxy-server", "--remote-debugging-pipe", "--user-data-dir="+profile, "about:blank")
	cmd.ExtraFiles = []*os.File{inRead, outWrite}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	inRead.Close()
	outWrite.Close()
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		in.Close()
		out.Close()
		_ = os.RemoveAll(profile)
	})
	return &chrome{t: t, in: in, out: bufio.NewReader(out)}
}

func (c *chrome) call(session, method string, params, into any) {
	c.t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.id++
	b, _ := json.Marshal(map[string]any{"id": c.id, "sessionId": session, "method": method, "params": params})
	if session == "" {
		b, _ = json.Marshal(map[string]any{"id": c.id, "method": method, "params": params})
	}
	if _, err := c.in.Write(append(b, 0)); err != nil {
		c.t.Fatal(err)
	}
	for {
		line, err := c.out.ReadBytes(0)
		if err != nil {
			c.t.Fatal(err)
		}
		var m struct {
			ID     int
			Method string
			Params json.RawMessage
			Result json.RawMessage
			Error  *struct{ Message string }
		}
		if err := json.Unmarshal(line[:len(line)-1], &m); err != nil {
			c.t.Fatal(err)
		}
		if m.Method == "Runtime.exceptionThrown" || m.Method == "Log.entryAdded" && strings.Contains(string(m.Params), `"level":"error"`) {
			c.errs = append(c.errs, string(m.Params))
		}
		if m.ID != c.id {
			continue
		}
		// The page is just being replaced by the next one. It has no answer yet,
		// and eval returns "<nil>".
		if m.Error != nil && method == "Runtime.evaluate" && strings.Contains(m.Error.Message, "navigated or closed") {
			return
		}
		if m.Error != nil {
			c.t.Fatalf("%s: %s", method, m.Error.Message)
		}
		if into != nil {
			if err := json.Unmarshal(m.Result, into); err != nil {
				c.t.Fatal(err)
			}
		}
		return
	}
}

func (c *chrome) open(url string) *tab {
	c.t.Helper()
	var target struct{ TargetID string }
	c.call("", "Target.createTarget", map[string]any{"url": "about:blank"}, &target)
	var s struct{ SessionID string }
	c.call("", "Target.attachToTarget", map[string]any{"targetId": target.TargetID, "flatten": true}, &s)
	p := &tab{c, s.SessionID}
	for _, m := range []string{"Runtime.enable", "Log.enable", "Page.enable"} {
		c.call(p.session, m, map[string]any{}, nil)
	}
	c.call(p.session, "Page.navigate", map[string]any{"url": url}, nil)
	return p
}

// eval runs a script in the page and returns its value as text.
func (p *tab) eval(script string) string {
	p.t.Helper()
	var r struct {
		Result struct{ Value any }
		// ExceptionDetails is only there after a mistake.
		ExceptionDetails any
	}
	p.call(p.session, "Runtime.evaluate", map[string]any{"expression": script, "awaitPromise": true, "returnByValue": true, "userGesture": true}, &r)
	if r.ExceptionDetails != nil {
		return fmt.Sprint("exception: ", r.ExceptionDetails)
	}
	return fmt.Sprint(r.Result.Value)
}

func (p *tab) wait(script string) {
	p.t.Helper()
	for range 200 {
		if p.eval("Boolean("+script+")") == "true" {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	p.t.Fatalf("this never became true: %s\n%s", script, p.eval("document.body.innerText"))
}

func (p *tab) heading(text string) {
	p.t.Helper()
	p.wait(fmt.Sprintf("(document.querySelector('h1')||{}).textContent===%q", text))
}

func (p *tab) click(text string) {
	p.t.Helper()
	find := fmt.Sprintf("[...document.querySelectorAll('button,a')].find((x)=>x.textContent.trim()===%q&&!x.disabled)", text)
	p.wait(find)
	p.eval(find + ".click()")
}

func TestWholeWayInABrowser(t *testing.T) {
	c := browser(t)
	s := bench(t, loudAndSilent)
	// A name that would be markup, if the page treated it as such.
	d := filepath.Join(s.dir, "drill.yaml")
	b, _ := os.ReadFile(d)
	const name = `<img src=x onerror=document.title=1><b id=evil>Name</b>`
	if err := os.WriteFile(d, []byte(strings.Replace(string(b), "name: Placeholder", "name: '"+name+"'", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	p := c.open(s.base + "/#t=" + s.secret)
	p.heading("Almost ready")
	if got := p.eval("location.href + document.cookie + JSON.stringify(localStorage) + history.length"); strings.Contains(got, s.secret) {
		t.Errorf("the secret stays in %s", got)
	}
	p.click("Tests")
	p.click(name)
	p.heading(name)
	p.click("Approve this test")
	p.wait("document.body.innerText.includes('Take back the approval')")
	p.click("Run a check")
	p.click("Run 1 test on 1 computer")
	p.heading("1 of 2 alarms did not go off")
	if got := p.eval("[...document.querySelectorAll('body *')].flatMap((e)=>[...e.childNodes]).filter((x)=>x.nodeType===3&&/^(false|true|null|undefined|NaN)$/.test(x.data.trim())).length"); got != "0" {
		t.Error("the page shows a value of the program instead of words")
	}
	if got := p.eval("document.querySelectorAll('#evil, img[src=x], script:not([src])').length"); got != "0" {
		t.Error("text from a file became markup")
	}
	// Names from the address are names, not parts of the program.
	for _, x := range []string{"#/run/__proto__/0", "#/constructor", "#/results/__proto__"} {
		p.eval("location.hash='#/tests'")
		p.heading("Tests")
		p.eval("location.hash='" + x + "'")
		p.wait("document.querySelector('h1').textContent!=='Tests'")
	}
	if got := p.eval("'results' in {}"); got != "false" {
		t.Error("an address changed the program")
	}
	c.errs = nil // the run that does not exist
	// The files change while the page is open: the old view starts nothing.
	p.click("Run a check")
	p.wait("document.body.innerText.includes('Run 1 test')")
	sc := filepath.Join(s.dir, "scope.yaml")
	b, _ = os.ReadFile(sc)
	_ = os.WriteFile(sc, append(b, "# touched\n"...), 0o600)
	p.click("Run 1 test on 1 computer")
	p.wait("document.body.innerText.includes('Nothing was done')")
	if n := len(s.state().Runs); n != 1 {
		t.Errorf("%d runs", n)
	}
	// Reloading keeps the tab connected. Only the refusal above was an error.
	p.eval("location.reload()")
	p.heading("Run a check")
	if len(c.errs) != 1 || !strings.Contains(c.errs[0], "409") {
		t.Errorf("errors in the browser: %q", c.errs)
	}
	p.click("Close ProveFire")
	p.heading("ProveFire is closed")
	if got := p.eval("sessionStorage.length"); got != "0" {
		t.Error("the secret stays in the closed tab")
	}
	// A tab without the secret shows nothing.
	other := bench(t, loudAndSilent)
	c.open(other.base + "/").heading("This tab is not connected to ProveFire")
}

// The fingerprint is shown, and what was typed before is still there.
func TestConnectInABrowser(t *testing.T) {
	c := browser(t)
	srv, _ := elastic(t, "key-9f2")
	s := serve(t, Options{})
	p := c.open(s.base + "/#t=" + s.secret)
	p.click("Set up ProveFire")
	p.heading("Connect your alarm system")
	for id, v := range map[string]string{"elasticsearch": srv.URL, "kibana": srv.URL, "secret": "key-9f2"} {
		p.eval(fmt.Sprintf("(()=>{const i=document.getElementById('f-%s');i.value=%q;i.dispatchEvent(new Event('input'))})()", id, v))
	}
	p.click("Test the connection")
	p.wait("document.body.innerText.includes('Is this really your server?')")
	p.click("Test the connection")
	if got := p.eval("document.querySelector('.agree input').checkValidity()"); got != "false" {
		t.Error("the fingerprint does not need a confirmation")
	}
	p.eval("document.querySelector('.agree input').click()")
	p.click("Test the connection")
	p.heading("Add the computers to test")
	if strings.Contains(p.eval("document.documentElement.outerHTML"), "key-9f2") {
		t.Error("the key is in the page")
	}
}

// The browser gets a file, and the file leads to the connected page.
func TestTheFileOpensThePage(t *testing.T) {
	c, doors := browser(t), make(chan string, 1)
	serve(t, Options{Open: func(p string) error { doors <- p; return nil }})
	c.open("file://" + <-doors).heading("Would your security alarms really go off?")
}

// A website that is open in the same browser tries what a website can.
func TestOtherWebsiteInTheSameBrowser(t *testing.T) {
	c := browser(t)
	s := bench(t, loudAndSilent)
	own := c.open(s.base + "/#t=" + s.secret)
	own.heading("Almost ready")
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, "<!doctype html><title>evil</title>ready")
	}))
	defer evil.Close()
	p := c.open(evil.URL)
	p.wait("document.body && document.body.innerText==='ready'")
	for name, script := range map[string]string{
		"read":                `fetch(U+"/api/state").then((r)=>"read "+r.status,()=>"refused")`,
		"read with a header":  `fetch(U+"/api/state",{headers:{Authorization:"Bearer x"}}).then((r)=>"read "+r.status,()=>"refused")`,
		"read the page":       `fetch(U+"/").then((r)=>r.text(),()=>"refused")`,
		"quit as JSON":        `fetch(U+"/api/quit",{method:"POST",body:"{}",headers:{"Content-Type":"application/json"}}).then((r)=>"sent",()=>"refused")`,
		"load it as a script": `new Promise((ok)=>{const e=document.createElement("script");e.src=U+"/app.js";e.onload=()=>ok("loaded");e.onerror=()=>ok("refused");document.head.append(e)})`,
	} {
		if got := p.eval(strings.Replace(script, "U", fmt.Sprintf("%q", s.base), 1)); got != "refused" {
			t.Errorf("%s: %s", name, got)
		}
	}
	// These are sent, because a browser asks nobody first. They must do nothing.
	p.eval(strings.ReplaceAll(`(async()=>{await fetch(U+"/api/quit",{method:"POST",mode:"no-cors",body:"{}"}).catch(()=>0);
const f=document.createElement("iframe");f.name="f";document.body.append(f);
const g=document.createElement("form");g.method="post";g.action=U+"/api/quit";g.target="f";g.enctype="text/plain";document.body.append(g);g.submit();
const i=document.createElement("iframe");i.id="i";i.src=U+"/";document.body.append(i);await new Promise((ok)=>setTimeout(ok,700))})()`, "U", fmt.Sprintf("%q", s.base)))
	if got := p.eval(`(()=>{try{return document.getElementById("i").contentDocument?"open":"closed"}catch{return "closed"}})()`); got != "closed" {
		t.Error("the page can be read in a frame")
	}
	select {
	case <-s.done:
		t.Fatal("a website closed ProveFire")
	default:
	}
	if !s.state().Ready {
		t.Error("ProveFire does not answer any more")
	}
}

// Nothing that is unknown may look like a success, whatever the engine reports.
func TestUnknownNeverLooksLikeSuccess(t *testing.T) {
	c := browser(t)
	s := bench(t, loudAndSilent)
	stations := [][]check.Step{{check.Ran}, {check.Recorded}, {check.Shipped, check.OnTime, check.Parsed}, {check.RuleReady, check.Matched}, {check.Alerted, check.Delivered}}
	chain := func(known int) map[check.Step]check.Finding {
		m, n := map[check.Step]check.Finding{}, 0
		for _, st := range stations {
			for _, x := range st {
				if n < known {
					m[x] = check.Finding{State: check.OK}
				} else {
					m[x] = check.Finding{State: check.Unknown, Detail: "nobody knows"}
				}
				n++
			}
		}
		return m
	}
	rep := check.Report{Schema: 1, Version: "test", Started: time.Now(), Finished: time.Now(), Approval: "Test"}
	add := func(st check.Status, known int, d *check.Diagnosis) {
		rep.Results = append(rep.Results, check.Result{Target: "here", Drill: "placeholder", Name: "N", Variant: fmt.Sprint("v", len(rep.Results)), Rule: "R", Status: st, Chain: chain(known), Diagnosis: d, Attempt: &agent.Result{}})
	}
	for known := range 10 {
		add(check.StatusInconclusive, known, nil)
		add(check.StatusMissed, known, nil)
	}
	var steps []check.Step
	for _, st := range stations {
		steps = append(steps, st...)
	}
	for i, x := range steps {
		add(check.StatusMissed, i, &check.Diagnosis{Cause: x})
		add(check.StatusMissed, 0, &check.Diagnosis{Cause: x})
	}
	add("a-word-from-the-future", 9, nil)
	b, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	_ = os.Mkdir(filepath.Join(s.dir, "results"), 0o700)
	if err := os.WriteFile(filepath.Join(s.dir, "results", "20260101T000000Z.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	p := c.open(s.base + "/#t=" + s.secret)
	p.wait("document.querySelectorAll('.board li').length===" + fmt.Sprint(len(rep.Results)))
	var rows []struct {
		Cells  []string
		Spoken string
		Label  string
		Class  string
	}
	text := p.eval(`JSON.stringify([...document.querySelectorAll(".board li")].map((l)=>({Cells:[...l.querySelectorAll(".stop")].map((x)=>x.className.replace("stop ","")),Spoken:l.querySelector(".track").getAttribute("aria-label"),Label:l.querySelector(".result").textContent,Class:l.querySelector(".result").className})))`)
	if err := json.Unmarshal([]byte(text), &rows); err != nil {
		t.Fatal(err, text)
	}
	for i, row := range rows {
		r := rep.Results[i]
		if len(row.Cells) != 5 || row.Cells[4] == "bell" || row.Cells[4] == "ok" || strings.Contains(row.Spoken, "The alarm went off: yes") || strings.Contains(row.Class, "detected") || strings.HasPrefix(row.Label, "Went off") {
			t.Errorf("%s %v looks like a success: %+v", r.Status, r.Diagnosis, row)
		}
		for k, cell := range row.Cells {
			fine := slices.ContainsFunc(stations[k], func(x check.Step) bool { return r.Chain[x].State == check.OK })
			if cell == "ok" && !fine {
				t.Errorf("result %d, station %d is unknown and looks fine: %+v", i, k, row)
			}
		}
	}
	if got := p.eval("document.querySelector('h1').textContent"); !strings.Contains(got, "did not go off") {
		t.Error(got)
	}
}
