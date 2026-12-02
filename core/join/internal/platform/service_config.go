package platform

import (
	"encoding/xml"
	"io"
	"strings"

	"hogman/join/internal/fsutil"
)

// ParseLaunchPlistProgram extracts the executable path (ProgramArguments[0] or
// Program) from a macOS LaunchAgent plist XML document.
func ParseLaunchPlistProgram(plistXML string) string {
	dec := xml.NewDecoder(strings.NewReader(plistXML))
	inKey := false
	lastKey := ""
	inProgArgs := false
	inProg := false
	for {
		tok, err := dec.Token()
		if err == io.EOF || err != nil {
			return ""
		}
		switch t := tok.(type) {
		case xml.StartElement:
			switch t.Name.Local {
			case "key":
				inKey = true
			case "array":
				if lastKey == "ProgramArguments" {
					inProgArgs = true
				}
			case "string":
				if inProgArgs {
					var val string
					if err := dec.DecodeElement(&val, &t); err == nil {
						return strings.TrimSpace(val)
					}
					return ""
				}
				if inProg {
					var val string
					if err := dec.DecodeElement(&val, &t); err == nil {
						return strings.TrimSpace(val)
					}
					return ""
				}
			}
		case xml.EndElement:
			switch t.Name.Local {
			case "key":
				inKey = false
			case "array":
				if inProgArgs {
					return ""
				}
			}
		case xml.CharData:
			if inKey {
				lastKey = strings.TrimSpace(string(t))
				inProg = lastKey == "Program"
			}
		}
	}
}

// ParseSystemdUnitExecBinary extracts the executable path from ExecStart= in a
// systemd unit file (handling optional systemd command prefixes and quoting).
func ParseSystemdUnitExecBinary(unitContent string) string {
	for _, rawLine := range strings.Split(unitContent, "\n") {
		line := strings.TrimSpace(rawLine)
		if !strings.HasPrefix(line, "ExecStart=") {
			continue
		}
		val := strings.TrimSpace(strings.TrimPrefix(line, "ExecStart="))
		if val == "" {
			continue
		}
		val = strings.TrimLeft(val, "-@+!:")
		val = strings.TrimSpace(val)
		if val == "" {
			continue
		}
		if strings.HasPrefix(val, "\"") {
			var b strings.Builder
			escaped := false
			for i := 1; i < len(val); i++ {
				ch := val[i]
				if escaped {
					b.WriteByte(ch)
					escaped = false
					continue
				}
				if ch == '\\' {
					escaped = true
					continue
				}
				if ch == '"' {
					return strings.TrimSpace(b.String())
				}
				b.WriteByte(ch)
			}
			return strings.TrimSpace(b.String())
		}
		if sp := strings.IndexAny(val, " \t"); sp >= 0 {
			return strings.TrimSpace(val[:sp])
		}
		return val
	}
	return ""
}

// ParseWindowsRunBinary extracts the executable path from a Windows HKCU Run
// command line such as `"C:\Users\...\hogman.exe" agent "..."`.
func ParseWindowsRunBinary(cmdLine string) string {
	s := strings.TrimSpace(cmdLine)
	if s == "" {
		return ""
	}
	if strings.HasPrefix(s, "\"") {
		if end := strings.IndexByte(s[1:], '"'); end >= 0 {
			return strings.TrimSpace(s[1 : 1+end])
		}
		return strings.TrimSpace(s[1:])
	}
	if sp := strings.IndexAny(s, " \t"); sp >= 0 {
		return strings.TrimSpace(s[:sp])
	}
	return s
}

// IsKnownLegacyHogmanBinary reports whether binPath's filename matches a known
// Hogman client binary name (hogman, hogman.exe, hogman-join, hogman-join.exe).
func IsKnownLegacyHogmanBinary(binPath string) bool {
	p := strings.TrimSpace(binPath)
	if p == "" {
		return false
	}
	base := p
	if idx := strings.LastIndexAny(base, `/\`); idx >= 0 {
		base = base[idx+1:]
	}
	return isHogmanBinaryBase(base)
}

// AgentServiceNeedsCanonical reports whether zone has an installed login service
// whose configured executable differs from canonicalBin.
func AgentServiceNeedsCanonical(zone, canonicalBin string) bool {
	if zone == "" || canonicalBin == "" {
		return false
	}
	cur := ConfiguredAgentBinary(zone)
	if cur == "" {
		return false
	}
	return !fsutil.SameFilePath(cur, canonicalBin)
}
