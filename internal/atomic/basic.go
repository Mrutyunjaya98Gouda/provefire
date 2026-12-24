package atomic

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/Mrutyunjaya98Gouda/provefire/internal/drill"
)

// commit is the state of the library from which the basic tests come.
const commit = "a0e3f9bc69fed2fd711bd1f1aa87a40c33482fe6"

// Source is where the basic tests are fetched from.
const Source = "https://raw.githubusercontent.com/redcanaryco/atomic-red-team/" + commit + "/atomics/"

// Basic is a test for a first check. ProveFire holds only its name and the
// SHA-256 of the drill that it becomes, not the test itself.
type Basic struct {
	GUID, Technique, SHA256 string
	// Title and About explain it to a person without technical knowledge.
	Title, About string
}

// BasicTests only read information and need no root. The owner of ProveFire
// approved each of them, and they ran in the lab ([lab/results-atomic.json]).
var BasicTests = []Basic{
	{"bf23c7dc-1004-4949-8262-4c1d1ef87702", "T1059.004", "667c6fda00cba2f25c26744f9f41f43248633dee0e78d0dda1cc12915238d8b0",
		"Listing the command shells", "Shows an intruder which command programs are there."},
	{"d57dfc9e-ed9a-418e-88f8-b59c85f8cfd1", "T1652", "8747788c98a837db660cfd0bd0cd8f8b1de45e361c3ccb809cdc29e1aabab084",
		"Listing the hardware drivers", "Shows an intruder what the computer is and how to hide on it."},
	{"bcf05343-ef1d-4052-8a27-b00c9be42b9f", "T1049", "aafbe601668b1f16f816e5387f674cda37c72a27e89681573588a3d51c688d50",
		"Listing the network connections", "Shows an intruder which other computers can be reached from here."},
	{"034fe21c-3186-49dd-8d5d-128b35f181c7", "T1082", "1236854d66a7a26053655c6713b1c92fed6f0ff0b5e2ac51baeb37f925d27cc4",
		"Listing the parts of the system core", "Shows an intruder whether this is a virtual computer and what protects it."},
	{"f4b26bce-4c2c-46c0-bcc5-fce062d38bef", "T1007", "b444fa6197017cc4287cc549fb9fb1792337a6b07a703c2210306360ed9f8afc",
		"Listing the running services", "Shows an intruder which programs could have a weakness."},
	{"e6f36545-dc1e-47f0-9f48-7f730f54a02e", "T1087.001", "d94b4ea1a02f9067180df7edf072eca1d8f838f43286ebf8f05bbc013962b089",
		"Listing the user accounts", "Intruders look for accounts that they can take over."},
	{"952931a4-af0b-4335-bbbe-73c8c5b327ae", "T1069.001", "346232927e6b3576e0008fa4e35a4154cd132a5d1f76b5b042fc5ff77bb4a9c0",
		"Listing the user groups", "Shows an intruder which accounts have special rights."},
	{"23b91cd2-c99c-4002-9e41-317c63e024a2", "T1518.001", "b23eeb4d5e4172e69e38962f5942d482591a405991cf7f5535bdb18e67dfc784",
		"Looking for security programs", "Intruders look for the programs that could notice them."},
	{"486e88ea-4f56-470f-9b57-3f4d73f39133", "T1082", "dabe0dc0dae84a4b08017b3c7fa848b77c3125272b7ca8a72d6f2b4ea2a22da3",
		"Looking up the computer's name", "One of the first things that an intruder does on a new computer."},
	{"837d609b-845e-4519-90ce-edc3b4b0e138", "T1614.001", "d3df0878425ed878c2a9f3f3800418d6ac315cc4f2f5ffd13259ebd6d625c0df",
		"Reading the language settings", "Some malicious programs check the language before they start."},
	{"7c86c55c-70fa-4a05-83c9-3aa19b145d1a", "T1201", "691f049618b0a263ee615e9355909bf6c12cd0e753c0e32ff676f6c9fb4d7585",
		"Reading the password rules", "Intruders read the password rules before they guess passwords."},
	{"2a9b677d-a230-44f4-ad86-782df1ef108c", "T1033", "8e34260509c05f1c79cda614d1c270efd7f37a346819f8547aa9c7ef4b39c891",
		"Seeing who is signed in", "Intruders look who else is on the computer before they do anything noticeable."},
}

// suffix is how the id of its drill ends.
func (b Basic) suffix() string { return "-" + b.GUID[:8] }

// Describe finds the plain words for a drill.
func Describe(d *drill.Drill) (title, about string, ok bool) {
	for _, b := range BasicTests {
		if d.Digest == b.SHA256 {
			return b.Title, b.About, true
		}
	}
	return "", "", false
}

// Fetch downloads one basic test and turns it into a drill file. Whatever the
// server sends, only the known drill is accepted. Nothing runs.
func (b Basic) Fetch(ctx context.Context, source string) (id string, data []byte, err error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, source+b.Technique+"/"+b.Technique+".yaml", nil)
	if err != nil {
		return "", nil, err
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return "", nil, fmt.Errorf("%s answered %s", req.URL.Host, res.Status)
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxFile))
	if err != nil {
		return "", nil, err
	}
	var f file
	if err := yaml.Unmarshal(raw, &f); err != nil {
		return "", nil, err
	}
	for _, t := range f.Tests {
		if t.GUID != b.GUID {
			continue
		}
		t.Technique = f.Technique
		if data, err = t.Drill(); err != nil {
			return "", nil, err
		}
		d, err := drill.Parse(data)
		if err != nil {
			return "", nil, err
		}
		if d.Digest != b.SHA256 || !strings.HasSuffix(d.ID, b.suffix()) {
			return "", nil, errors.New("the downloaded test is not the known one, so it was not kept")
		}
		return d.ID, data, nil
	}
	return "", nil, errors.New("the download does not hold the test")
}
