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
		if !ok || d.Action != "deny" {
			t.Errorf("%q: got %+v ok=%v, want floor deny", cmd, d, ok)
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
