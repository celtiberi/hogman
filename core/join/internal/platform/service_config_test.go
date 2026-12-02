package platform

import "testing"

func TestParseLaunchPlistProgram(t *testing.T) {
	t.Parallel()
	plist := `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>network.hogman.north-barn.pens.hogman.network</string>
  <key>ProgramArguments</key><array>
    <string>/opt/home/alice/Library/Application Support/hogman/north-barn.pens.hogman.network/hogman-join</string>
    <string>agent</string>
    <string>/opt/home/alice/Library/Application Support/hogman/north-barn.pens.hogman.network</string>
  </array>
</dict></plist>`
	got := ParseLaunchPlistProgram(plist)
	want := "/opt/home/alice/Library/Application Support/hogman/north-barn.pens.hogman.network/hogman-join"
	if got != want {
		t.Fatalf("ParseLaunchPlistProgram = %q, want %q", got, want)
	}

	programOnly := `<plist version="1.0"><dict><key>Program</key><string>/opt/hogman/bin/hogman</string></dict></plist>`
	if got := ParseLaunchPlistProgram(programOnly); got != "/opt/hogman/bin/hogman" {
		t.Fatalf("Program fallback = %q, want /opt/hogman/bin/hogman", got)
	}
}

func TestParseSystemdUnitExecBinary(t *testing.T) {
	t.Parallel()
	quoted := "[Unit]\nDescription=test\n[Service]\nExecStart=\"/home/user/.config/hogman/north-barn.pens.hogman.network/hogman-join\" agent \"/home/user/.config/hogman/north-barn.pens.hogman.network\"\n"
	if got := ParseSystemdUnitExecBinary(quoted); got != "/home/user/.config/hogman/north-barn.pens.hogman.network/hogman-join" {
		t.Fatalf("quoted ExecStart = %q", got)
	}
	unquoted := "[Service]\nExecStart=-/usr/local/bin/hogman agent /tmp/pen\n"
	if got := ParseSystemdUnitExecBinary(unquoted); got != "/usr/local/bin/hogman" {
		t.Fatalf("unquoted ExecStart = %q", got)
	}
}

func TestParseWindowsRunBinary(t *testing.T) {
	t.Parallel()
	quoted := `"C:\Users\Alice\AppData\Roaming\hogman\north-barn.pens.hogman.network\hogman-join.exe" agent "C:\Users\Alice\AppData\Roaming\hogman\north-barn.pens.hogman.network"`
	if got := ParseWindowsRunBinary(quoted); got != `C:\Users\Alice\AppData\Roaming\hogman\north-barn.pens.hogman.network\hogman-join.exe` {
		t.Fatalf("quoted Run = %q", got)
	}
	unquoted := `C:\hogman\hogman.exe agent C:\pen`
	if got := ParseWindowsRunBinary(unquoted); got != `C:\hogman\hogman.exe` {
		t.Fatalf("unquoted Run = %q", got)
	}
}

func TestIsKnownLegacyHogmanBinary(t *testing.T) {
	t.Parallel()
	for _, good := range []string{
		"/home/u/.config/hogman/north-barn/hogman-join",
		"/opt/home/u/Library/Application Support/hogman/north-barn/hogman",
		`C:\Hogman\north-barn\hogman-join.exe`,
		`C:\Hogman\hogman.exe`,
	} {
		if !IsKnownLegacyHogmanBinary(good) {
			t.Fatalf("expected %q to be recognized as legacy hogman binary", good)
		}
	}
	for _, bad := range []string{
		"",
		"/usr/bin/python3",
		"/tmp/not-hogman",
		`C:\Windows\System32\cmd.exe`,
	} {
		if IsKnownLegacyHogmanBinary(bad) {
			t.Fatalf("expected %q NOT to be recognized as legacy hogman binary", bad)
		}
	}
}
