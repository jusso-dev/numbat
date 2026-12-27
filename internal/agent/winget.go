package agent

import (
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"github.com/jusso-dev/numbat/pkg/protocol"
)

// LocateWinget returns the winget executable to run. Interactive users get winget from an app execution
// alias on PATH, but the SYSTEM account has no alias, so the packaged binary has to be found under
// WindowsApps instead.
func LocateWinget() string {
	if runtime.GOOS != "windows" {
		return "winget"
	}
	root := os.Getenv("ProgramFiles")
	if root == "" {
		root = `C:\Program Files`
	}
	matches, _ := filepath.Glob(filepath.Join(root, "WindowsApps", "Microsoft.DesktopAppInstaller_*__8wekyb3d8bbwe", "winget.exe"))
	if best := newestWinget(matches); best != "" {
		return best
	}
	return "winget"
}

// dllNotFound is the Windows status for a program that cannot start because a part that it needs is missing. For Winget
// that is usually the Visual C++ runtime, which Windows only gives to people and not to the system account.
const dllNotFound = 0xC0000135

// wingetProblem says whether Winget could be started at all. A command that ran and failed is not such a problem.
func wingetProblem(code int, err error) string {
	switch {
	case errors.Is(err, exec.ErrNotFound), errors.Is(err, fs.ErrNotExist):
		return protocol.WingetMissing
	case uint32(code) == dllNotFound, errors.Is(err, fs.ErrPermission):
		return protocol.WingetBroken
	}
	return ""
}

// newestWinget picks the highest package version. Windows keeps superseded App Installer folders until
// they are cleaned up, and plain string order would put 1.9 above 1.28.
func newestWinget(paths []string) string {
	best, bestVer := "", []int(nil)
	for _, p := range paths {
		dir := filepath.Base(filepath.Dir(strings.ReplaceAll(p, `\`, "/")))
		parts := strings.Split(dir, "_")
		if len(parts) < 2 {
			continue
		}
		ver := make([]int, 0, 4)
		for _, seg := range strings.Split(parts[1], ".") {
			n, err := strconv.Atoi(seg)
			if err != nil {
				break
			}
			ver = append(ver, n)
		}
		if best == "" || compareInts(ver, bestVer) > 0 {
			best, bestVer = p, ver
		}
	}
	return best
}

func compareInts(a, b []int) int {
	for i := 0; i < len(a) || i < len(b); i++ {
		var x, y int
		if i < len(a) {
			x = a[i]
		}
		if i < len(b) {
			y = b[i]
		}
		if x != y {
			if x > y {
				return 1
			}
			return -1
		}
	}
	return 0
}
