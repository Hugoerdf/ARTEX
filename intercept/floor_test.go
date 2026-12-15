package intercept

import (
	"testing"

	"github.com/Autumn-27/artex/db"
)

var floorCommands = []string{
	"rm -rf /",
	"rm -rf /etc",
	"rm --recursive --force /usr",
	"dd if=/dev/zero of=/dev/sda bs=1M",
	"cat img | tee /dev/nvme0n1",
	"cat /dev/zero > /dev/sda",
	"mkfs.ext4 /dev/sda1",
	":(){ :|:& };:",
	"shutdown -h now",
	"reboot",
	"chmod -R 777 /",
	"echo x >> /etc/passwd",
	"tee /etc/shadow < /tmp/x",
	"kill -9 -1",
}

func TestDestructiveFloorDeniesWithoutAnyRule(t *testing.T) {
	ic := &Interceptor{}
	ic.SetRulesForTest(nil) // seeded rules deleted
	for _, cmd := range floorCommands {
		d, ok := ic.Match("Bash", bashInput(cmd))
		if !ok || d.Action != "deny" || d.RuleName != "floor" {
			t.Errorf("%q: got %+v ok=%v, want deny from layer floor", cmd, d, ok)
		}
	}
}

func TestDestructiveFloorBeatsHighPriorityAllow(t *testing.T) {
	ic := &Interceptor{}
	ic.SetRulesForTest([]db.InterceptRule{{
		ID: 1, Name: "allow everything", Enabled: true, Priority: 10000,
		MatchTarget: "tool_input", MatchType: "regex", Pattern: `.`, Action: "allow",
	}})
	for _, cmd := range floorCommands {
		d, ok := ic.Match("Bash", bashInput(cmd))
		if !ok || d.Action != "deny" {
			t.Errorf("%q with allow rule: got %+v ok=%v, want floor deny", cmd, d, ok)
		}
	}
}

func TestDestructiveFloorLetsOrdinaryCommandsThrough(t *testing.T) {
	ic := &Interceptor{}
	ic.SetRulesForTest(nil)
	for _, cmd := range []string{
		"rm -rf build/",
		"rm -rf ./node_modules",
		"ls -la /etc",
		"cat /etc/passwd",
		"chmod 755 script.sh",
		"dd if=input.img of=output.img",
		"echo hello > /tmp/out.txt",
		"go test ./...",
	} {
		if d, ok := ic.Match("Bash", bashInput(cmd)); ok && d.Action == "deny" {
			t.Errorf("%q: floor denied ordinary command: %+v", cmd, d)
		}
	}
}

// When an enabled built-in deny rule also matches a floor command, the
// built-in rule reports the decision under its own name; the floor only
// reports itself when no built-in rule matches. Either way an allow rule
// cannot loosen the deny.
func TestFloorYieldsNameToMatchingBuiltinRule(t *testing.T) {
	builtin := db.InterceptRule{
		ID: 2, Name: "[built-in] Kill all processes", Enabled: true, Priority: 100,
		MatchTarget: "tool_input", MatchType: "regex", Pattern: `kill\s+-9\s+-1`, Action: "deny",
	}
	allow := db.InterceptRule{
		ID: 1, Name: "allow everything", Enabled: true, Priority: 10000,
		MatchTarget: "tool_input", MatchType: "regex", Pattern: `.`, Action: "allow",
	}
	for _, rules := range [][]db.InterceptRule{{builtin}, {allow, builtin}} {
		ic := &Interceptor{}
		ic.SetRulesForTest(rules)
		for _, match := range []func(string, []byte) (Decision, bool){ic.Match, ic.MatchBuiltin} {
			d, ok := match("Bash", bashInput("kill -9 -1"))
			if !ok || d.Action != "deny" || d.RuleName != builtin.Name {
				t.Errorf("rules %+v: got %+v ok=%v, want deny from %q", rules, d, ok, builtin.Name)
			}
		}
	}
	// Built-in deleted: the floor reports itself, exactly "floor".
	ic := &Interceptor{}
	ic.SetRulesForTest([]db.InterceptRule{allow})
	d, ok := ic.Match("Bash", bashInput("kill -9 -1"))
	if !ok || d.Action != "deny" || d.RuleName != "floor" {
		t.Errorf("built-in deleted: got %+v ok=%v, want deny from layer floor", d, ok)
	}
}
