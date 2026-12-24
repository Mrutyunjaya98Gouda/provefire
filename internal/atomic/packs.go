package atomic

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/Mrutyunjaya98Gouda/provefire/internal/drill"
)

// commit is the state of the library from which the tests come.
const commit = "a0e3f9bc69fed2fd711bd1f1aa87a40c33482fe6"

// Source is where the tests are fetched from.
const Source = "https://raw.githubusercontent.com/redcanaryco/atomic-red-team/" + commit + "/atomics/"

// Basic is a test that ProveFire knows. It holds only its name and the SHA-256
// of the drill that it becomes, not the test itself.
type Basic struct {
	GUID, Technique, SHA256 string
	// Title and About explain it to a person without technical knowledge.
	Title, About string
}

// Pack is a group of tests that belong together. None of them needs root or an
// administrator. They read information, or write into their own folder.
type Pack struct {
	ID, System, Title, About string
	// Tried is set if the tests ran in the lab of ProveFire.
	Tried bool
	Tests []Basic
}

// Packs lists all of them, those for a first check first.
var Packs = []Pack{
	{ID: "linux-first", System: drill.Linux, Title: "First look at a Linux computer", About: "The usual first steps of an intruder. They only read information.", Tried: true, Tests: []Basic{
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
	}},
	{ID: "linux-system", System: drill.Linux, Title: "A closer look at a Linux computer", About: "What intruders look up once they are in: versions, settings, shared folders and start scripts.", Tried: true, Tests: []Basic{
		{"3a53734a-9e26-4f4b-ad15-059e767f5f14", "T1059.004", "d855d6b683ba9c2e3d2609f9df520f5eac953dc1f7b6f044524dae1e3e944271",
			"Reading the version of the system core", "Shows an intruder which known weaknesses the computer may have."},
		{"fcbdd43f-f4ad-42d5-98f3-0218097e2720", "T1082", "d90f994db42cb8ea560be53f92e68fdf69516e165a126e1deb277f4033c23b3d",
			"Reading the settings of a program's surroundings", "These settings sometimes hold passwords. The ones of this test hold none."},
		{"361fe49d-0c19-46ec-a483-ccb92d38e88e", "T1083", "1d07e309deba86d62e51709154778d95b5a2ba1fbee6d853fa97679945f9952c",
			"Looking for shared network folders", "Shared folders often hold files of the whole company."},
		{"d2791d72-b67f-4615-814f-ec824a91f514", "T1018", "31ca752d28d34b11c92dc98c3c1c88fe046331f90e4d9ef31a075b8b87326cc4",
			"Finding the way out of the network", "Shows an intruder which device connects the network to others."},
		{"07ce871a-b3c3-44a3-97fa-a20118fdc7c9", "T1614.001", "b9bfb815128a3dbea238f0f28a1f36183ff893545a5046e0b4ec8496825399a3",
			"Asking the system for its language", "Some malicious programs check the language before they start."},
		{"8f2a5d2b-4018-46d4-8f3f-0fea53754690", "T1007", "386b02c08675148b98d9ec37df4d1eff7e1458b9f363f17c6ab8192d80f511e0",
			"Listing the older start scripts", "Shows an intruder which programs start by themselves."},
		{"13c0fef5-9be9-4d7f-9c6b-901624e53770", "T1652", "9265e5edf8c492f4d4be5cd72f8e623eb0013a57b5d86e483bb0cdc0d32554f9",
			"Listing the driver files", "Shows an intruder which drivers could be misused."},
		{"085fe567-ac84-47c7-ac4c-2688ce28265b", "T1201", "074e8dd142189008ef5aa670329cd45ffca3223609f5e6daaf610a08141a7373",
			"Reading the rules for new passwords", "Intruders read the password rules before they guess passwords."},
	}},
	{ID: "linux-traces", System: drill.Linux, Title: "Disguise and hidden traces", About: "How intruders scramble commands and keep them out of the history. Everything happens in the test's own folder.", Tried: true, Tests: []Basic{
		{"5bec4cc8-f41e-437b-b417-33ff60acf9af", "T1059.004", "1c57f96a1727bd334c041b22b50977f8b4289e033062bd8e33a1c1863ca56c73",
			"Running a disguised command", "Intruders scramble commands so that they look like nonsense. The hidden command only shows the user's own name and number."},
		{"b04ed73c-7d43-4dc8-b563-a2fc595cba1a", "T1059.004", "b231fcd2c792bde9add93e0b736cae44c0c86a1493ae000b6e8aac4bc0c883d1",
			"Running a small loop of commands", "Prints five lines, as a simple attack script would."},
		{"4eafdb45-0f79-4d66-aa86-a3e2c08791f5", "T1690", "d2aa5e2fb136b6f5a4c66fe8e06a6b8000bb173c9b63d3d45053b104cd975181",
			"Switching off the command history", "Intruders do this so that nobody can see later what they typed. It only affects the test itself."},
		{"53b03a54-4529-4992-852d-a00b4b7215a6", "T1070.003", "6925f7b7e97120a7b28a8627e35091d081e0291bfd38752cd1f2c59dc7a970d3",
			"Keeping commands out of the history", "A space in front of a command can keep it out of the history. The commands only show two names."},
		{"b1251c35-dcd3-4ea1-86da-36d27b54f31f", "T1070.003", "0fdbaedc75d2a6cc2e6f7a627a9ef01bae07794ef3081f557c02d9bbdfaad95c",
			"Emptying the command history", "Removes traces. It empties a new file in the test's own folder, not a real history."},
		{"47966a1d-df4f-4078-af65-db6d9aa20739", "T1070.003", "48d09c452f4503572c78c1f29ed402adc227659be06bbf63cf517c0df0317ed6",
			"Cutting the command history to nothing", "Another way to remove traces, also in the test's own folder."},
	}},
	{ID: "linux-rights", System: drill.Linux, Title: "Looking for rights and passwords", About: "How intruders look for more rights and for passwords. Real passwords are not touched.", Tried: true, Tests: []Basic{
		{"8e36da01-cd29-45fd-be72-8a0fcaad4481", "T1548.001", "e8e1ad6b0ee30997b855198d3521c9596a9dc7bee3143ea0324c6d5a73085421",
			"Looking for programs with an owner's rights", "A weakness in such a program can give an intruder full control."},
		{"3fb46e17-f337-4c14-9f9a-a471946533e2", "T1548.001", "c9415d48b8956c39576fb683ea3d28fbf5bad69437b78cf7bcc3cdf607547764",
			"Looking for programs with a group's rights", "These programs can give an intruder more rights."},
		{"d87d3b94-05b4-40f2-a80f-99864ffa6803", "T1552.003", "99bcd6ba264736a562f505540f6972b8f3208f9818a8e4d3d6d5a729f10b4c53",
			"Searching the command history for passwords", "People sometimes type passwords into commands. This looks into the test's own empty folder, not into a real history."},
	}},
	{ID: "windows-first", System: drill.Windows, Title: "First look at a Windows computer", About: "The usual first steps of an intruder. They only read information.", Tried: true, Tests: []Basic{
		{"aab580c7-cc30-4a7c-b5a9-46a29066b022", "T1033", "ee90517965b45006fe891ce6c44352f16a09553e5aead81e07c176e0a56be2d1",
			"Seeing one's own account and rights", "One of the first things that an intruder does on a new computer."},
		{"85cfbf23-4a1e-4342-8792-007e004b975f", "T1082", "494dafdf020b4750516e57e6cada12d674bdbdafc580f93458e0c3226475fd3c",
			"Looking up the computer's name", "One of the first things that an intruder does on a new computer."},
		{"66703791-c902-4560-8770-42b8a91f7667", "T1082", "908ce1db8b0e6e95d6ead1a4cb7117dde57b99f08aa124f1f2441ffd5eef7dde",
			"Listing the computer's details", "Shows an intruder what the computer is and which updates are missing."},
		{"c5806a4f-62b8-4900-980b-c7ec004e9908", "T1057", "0ea475221774492a901ba4163ee8b2eea7a447e6ebe929c466a3998ca7575efe",
			"Listing the running programs", "Intruders look for the programs that could notice them."},
		{"0940a971-809a-48f1-9c4d-b1d785e96ee5", "T1049", "cd89e3f25cf63859ca25dfbc1847ad6e7fe5b74098e34125c5106019731d8832",
			"Listing the network connections", "Shows an intruder which other computers can be reached from here."},
		{"1f454dd6-e134-44df-bebb-67de70fb6cd8", "T1069.001", "a8b15bdbb87c7c70390f67e09c2e12e5fe3d3d98102d07d489666beabd914a74",
			"Listing the user groups", "Shows an intruder which accounts have special rights."},
		{"4588d243-f24e-4549-b2e3-e627acc089f6", "T1201", "c132ab091ccaa28e33cab7255acdabd50f907f4296919a41d716fe3b633fd10a",
			"Reading the password rules", "Intruders read the password rules before they guess passwords."},
		{"ab39a04f-0c93-4540-9ff2-83f862c385ae", "T1135", "676a64628b303eff50d231c13e3246c786ef36c81315be3f076c807f1a576a3c",
			"Listing the shared folders", "Shows an intruder what can be reached over the network."},
		{"f92a380f-ced9-491f-b338-95a991418ce2", "T1518.001", "28159c532b4d36cf3fda70e5a08791ac71b3d89a65aed6032971a4ae66de9b4b",
			"Looking for security programs", "Intruders look for the programs that could notice them."},
		{"038263cb-00f4-4b0a-98ae-0696c67e1752", "T1016", "91c04e6422bdc4b7521507ebf46290cc0fe0d3b5f6759f188da0a1fd98af8d02",
			"Listing the rules of the firewall", "Shows an intruder which ways into the computer are open."},
		{"970ab6a1-0157-4f3f-9a73-ec4166754b23", "T1016", "5b590da0a4330a5ba5b51d5dbf02ce6e15a8aee11a01addc69d10c7a0678b1fc",
			"Reading the network settings", "Shows an intruder where this computer stands in the network."},
		{"51f17016-d8fa-4360-888a-df4bf92c4a04", "T1007", "1dda9a3b0396a957aae2fc4494f7d78bc7aa30ed419ec1c9e5a723859a4c7c03",
			"Listing the services", "Shows an intruder which programs could have a weakness."},
		{"631d4cf1-42c9-4209-8fe9-6bd4de9421be", "T1614.001", "a37f9f608981ed95983ace0406b26d7168fd3200f19f6e92973251e106217464",
			"Reading the language settings", "Some malicious programs check the language before they start."},
		{"a138085e-bfe5-46ba-a242-74a6fb884af3", "T1087.001", "bb11f8a266fea9fdeabeb940824847dedce7346e5b79c20339ca590799da138e",
			"Seeing who is signed in", "Intruders look who else is on the computer before they do anything noticeable."},
	}},
	{ID: "windows-powershell", System: drill.Windows, Title: "PowerShell on Windows", About: "The same kind of look, done with PowerShell, and one disguised command.", Tried: true, Tests: []Basic{
		{"3b3809b6-a54b-4f5b-8aff-cb51f2e97b34", "T1057", "5eb6408d470642660ced4e57ea8c1612d7bf572f01845a8bb618843d2c6765dd",
			"Listing the running programs with PowerShell", "Intruders look for the programs that could notice them."},
		{"f069f0f1-baad-4831-aa2b-eddac4baac4a", "T1049", "9e30a05da051924bfe9a511374714ab0a86175c40a5003385207518e5cc8b182",
			"Listing the network connections with PowerShell", "Shows an intruder which other computers can be reached from here."},
		{"a580462d-2c19-4bc7-8b9a-57a41b7d3ba4", "T1069.001", "471e40993e6f70b33fdb9d2aae4a10805a61b9680bed6988df01137f628f17bd",
			"Listing the administrators with PowerShell", "Intruders look for accounts with special rights."},
		{"1b0814d1-bb24-402d-9615-1b20c50733fb", "T1135", "852943dfff8beedc6ab81e051b0f3be5019c6c41f428786f824862b3b8ea396b",
			"Listing the shared folders with PowerShell", "Shows an intruder what can be reached over the network."},
		{"c49978f6-bd6e-4221-ad2c-9e3e30cc1e3b", "T1518", "44057252664d3401a3fc4d9aeec7b8e7adc6de63763be534b7068b0a282c5eb3",
			"Listing the installed programs", "Shows an intruder which programs could have a weakness."},
		{"a50d5a97-2531-499e-a1de-5544c74432c6", "T1027", "2a3e24a74f0af8778dcec1f72ec61b3c3a572e9bb241671aa764093dace8e733",
			"Running a disguised PowerShell command", "Intruders scramble commands so that they look like nonsense. The hidden command only prints a greeting."},
		{"235b30a2-e5b1-441f-9705-be6231c88ddd", "T1652", "e1954f7d6b2f01609ff224eab42229f39f7d584f35e9da2eb31db51625eb1032",
			"Listing the hardware drivers", "Shows an intruder which drivers could be misused."},
		{"2158908e-b7ef-4c21-8a83-3ce4dd05a924", "T1083", "bf157bea0a871a998a2641bda8f7f67b25994301911282e09c0090d17fccea6f",
			"Listing files and folders", "Intruders look for interesting files. This looks only into the test's own empty folder."},
		{"0e56bf29-ff49-4ea5-9af4-3b81283fd513", "T1552.001", "65fc707c61a449888ab19d0816561d26d6fe6bdbf387c7cc6ad33ca503555e26",
			"Searching files for passwords", "People sometimes write passwords into files. This looks only into the test's own empty folder."},
	}},
	{ID: "windows-registry", System: drill.Windows, Title: "Reading Windows settings", About: "What malicious programs read in the registry before they start.", Tried: true, Tests: []Basic{
		{"be3b5fe3-a575-4fb8-83f6-ad4a68dd5ce7", "T1082", "a614a282706c25a97eea15f6571666ea354afab9606ddccaf51d1916d468d839",
			"Reading the name of the Windows version", "Shows an intruder which known weaknesses the computer may have."},
		{"acfcd709-0013-4f1e-b9ee-bc1e7bafaaec", "T1082", "51dfa5b3b247a93d9cfaf3e5a460fa8ce8907adb0fa6c978711ee7969262ac70",
			"Reading the number of the Windows version", "Shows an intruder which updates are missing."},
		{"f2f91612-d904-49d7-87c2-6c165d23bead", "T1082", "803046f320b6ec7c3f54adf6f7c7ac39f375710d9b650a535ce025a62c1697ce",
			"Reading the version of the start-up program", "Some malicious programs check this way whether they run on a test computer."},
		{"96be6002-9200-47db-94cb-c3e27de1cb36", "T1082", "e717dbf81a2938ebc316d15ad86098099a26bfab0d746086e2506c74ea6f9b03",
			"Reading the country setting", "Some malicious programs only start in certain countries."},
		{"224b4daf-db44-404e-b6b2-f4d1f0126ef8", "T1082", "155fcd11aaea7ba5856310c75672375f8306d7d65d4f3c8f3b338a0d9aafe29b",
			"Reading the computer's own number", "Malicious programs use this number to recognise the computer later."},
		{"25c5d1f1-a24b-494a-a6c5-5f50a1ae7f47", "T1124", "19e713d85ad1de26e723e3b91888976a950995de8b97403ca2b116cb7f284b8a",
			"Reading the time zone", "Shows an intruder when people are at work."},
	}},
}

// FindPack returns a pack by its id.
func FindPack(id string) (Pack, bool) {
	i := slices.IndexFunc(Packs, func(p Pack) bool { return p.ID == id })
	if i < 0 {
		return Pack{}, false
	}
	return Packs[i], true
}

// suffix is how the id of its drill ends.
func (b Basic) suffix() string { return "-" + b.GUID[:8] }

// Describe finds the plain words for a drill.
func Describe(d *drill.Drill) (title, about string, ok bool) {
	for _, p := range Packs {
		for _, b := range p.Tests {
			if d.Digest == b.SHA256 {
				return b.Title, b.About, true
			}
		}
	}
	return "", "", false
}

// Fetch downloads one test and turns it into a drill file. Whatever the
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
