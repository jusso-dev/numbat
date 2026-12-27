package agent

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// linuxAdmins lists the accounts that can act as root: through sudo, or because their user number is 0. Only root can read
// the sudo rules. Without them, the members of the groups that usually have the right are the best answer.
func (c *Collector) linuxAdmins(ctx context.Context) []string {
	passwd, _ := os.ReadFile("/etc/passwd")
	rules, err := sudoRules("/")
	if err != nil {
		rules = "%sudo ALL=(ALL) ALL\n%wheel ALL=(ALL) ALL\n"
	}
	return sudoAdmins(rules, string(passwd), func(name string) string {
		out, _, err := c.Runner.Run(ctx, "getent", "group", name)
		if err != nil {
			return ""
		}
		return strings.TrimSpace(out)
	})
}

// sudoRules reads the sudo rules of the system under a folder, and the files that they include. A computer without sudo has
// none. SUSE 16 keeps its own in /usr/etc, and only uses those while there are none in /etc.
func sudoRules(root string) (string, error) {
	var rules strings.Builder
	seen := map[string]bool{}
	var read func(path string, needed bool) error
	read = func(path string, needed bool) error {
		if seen[path] || len(seen) > 200 {
			return nil
		}
		seen[path] = true
		raw, err := os.ReadFile(path)
		if errors.Is(err, fs.ErrNotExist) && !needed {
			return nil
		}
		if err != nil {
			return err
		}
		for line := range strings.Lines(string(raw)) {
			m := sudoInclude.FindStringSubmatch(line)
			if m == nil {
				rules.WriteString(line)
				continue
			}
			target := strings.Trim(m[2], `"`)
			if filepath.IsAbs(target) {
				target = filepath.Join(root, target)
			} else {
				target = filepath.Join(filepath.Dir(path), target)
			}
			if m[1] == "" {
				if err := read(target, false); err != nil {
					return err
				}
				continue
			}
			files, err := os.ReadDir(target)
			if err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}
			for _, f := range files {
				if f.IsDir() || strings.Contains(f.Name(), ".") || strings.HasSuffix(f.Name(), "~") {
					continue // sudo skips these too
				}
				if err := read(filepath.Join(target, f.Name()), false); err != nil {
					return err
				}
			}
		}
		rules.WriteString("\n")
		return nil
	}
	for _, etc := range []string{"etc", "usr/etc"} {
		if err := read(filepath.Join(root, etc, "sudoers"), false); err != nil || rules.Len() > 0 {
			return rules.String(), err
		}
	}
	return "", nil
}

var (
	sudoInclude = regexp.MustCompile(`^\s*[@#]include(dir)?\s+(\S.*?)\s*$`)
	sudoCommas  = regexp.MustCompile(`\s*,\s*`)
	sudoAlias   = regexp.MustCompile(`^(User|Runas|Cmnd)_Alias\s+(.*)$`)
	sudoComment = regexp.MustCompile(`(^|\s)#([^0-9].*)?$`) // #1000 is an account
	// sudoRule splits "alice,%ops web1=(root:adm) NOPASSWD:ALL" into who, the account they become, and what they can run.
	sudoRule = regexp.MustCompile(`^(\S+)\s+[^=]+=\s*(?:\(([^):]*)[^)]*\)\s*)?(.*)$`)
	// sudoTag matches what can come before a command, such as NOPASSWD: and TYPE=sysadm_t.
	sudoTag = regexp.MustCompile(`^(?:[A-Z_]+:\s*|[A-Z_]+=\S+\s+)+`)
)

// sudoAdmins finds who can run any command as root. group returns a group the way "getent group" does, or nothing when
// there is no such group.
func sudoAdmins(rules, passwd string, group func(name string) string) []string {
	const space = "\x00" // stands for an escaped space, which is part of a name
	type rule struct{ who, becomes, runs string }
	var found []rule
	aliases := map[string][]string{} // by kind and name
	asksForRoot := false
	for line := range strings.Lines(strings.ReplaceAll(rules, "\\\n", " ")) {
		line = sudoComment.ReplaceAllString(strings.ReplaceAll(strings.TrimSpace(line), `\ `, space), "")
		line = strings.TrimSpace(sudoCommas.ReplaceAllString(line, ","))
		if m := sudoAlias.FindStringSubmatch(line); m != nil {
			for _, def := range strings.Split(m[2], ":") { // one line can define several
				if name, members, ok := strings.Cut(def, "="); ok {
					aliases[m[1]+" "+strings.TrimSpace(name)] = strings.Split(strings.TrimSpace(members), ",")
				}
			}
			continue
		}
		if strings.HasPrefix(line, "Defaults") {
			for _, word := range []string{"targetpw", "rootpw", "runaspw"} {
				asksForRoot = asksForRoot || (strings.Contains(line, word) && !strings.Contains(line, "!"+word))
			}
			continue
		}
		if m := sudoRule.FindStringSubmatch(line); m != nil && !strings.HasPrefix(line, "Host_Alias") {
			found = append(found, rule{m[1], m[2], m[3]})
		}
	}
	// expand replaces the aliases in a list with what they stand for.
	expand := func(kind, list string) []string {
		out, used := strings.Split(list, ","), map[string]bool{}
		for i := 0; i < len(out); i++ {
			if members, ok := aliases[kind+" "+out[i]]; ok && !used[out[i]] {
				used[out[i]] = true
				out = append(out, members...)
			}
		}
		return out
	}
	var who []string
	for _, r := range found {
		asRoot := r.becomes == "" || slices.ContainsFunc(expand("Runas", r.becomes), func(a string) bool { return a == "ALL" || a == "root" || a == "#0" })
		anything := slices.ContainsFunc(strings.Split(r.runs, ","), func(command string) bool {
			return slices.Contains(expand("Cmnd", strings.TrimSpace(sudoTag.ReplaceAllString(command, ""))), "ALL")
		})
		if !asRoot || !anything {
			continue
		}
		for _, name := range expand("User", r.who) {
			if name == "ALL" && asksForRoot && !strings.Contains(r.runs, "NOPASSWD:") {
				continue // SUSE allows everyone, and then asks for the password of root
			}
			if _, alias := aliases["User "+name]; !alias {
				who = append(who, name)
			}
		}
	}

	numbers, primary := map[string]string{}, map[string][]string{}
	var admins []string
	for line := range strings.Lines(passwd) {
		f := strings.Split(line, ":")
		if len(f) < 4 {
			continue
		}
		numbers["#"+f[2]], primary[f[3]] = f[0], append(primary[f[3]], f[0])
		if f[2] == "0" {
			admins = append(admins, f[0])
		}
	}
	for _, raw := range who {
		name := strings.Trim(strings.ReplaceAll(strings.ReplaceAll(raw, space, " "), `\\`, `\`), `"`)
		groupName, isGroup := strings.CutPrefix(name, "%")
		switch {
		case name == "ALL":
			admins = append(admins, "Everyone")
		case isGroup:
			f := strings.Split(group(groupName), ":")
			if len(f) < 4 {
				continue // Ubuntu has a rule for a group called admin, which does not exist
			}
			members := primary[f[2]]
			if f[3] != "" {
				members = append(slices.Clone(members), strings.Split(f[3], ",")...)
			}
			if len(members) == 0 && !localGroup(groupName) {
				members = []string{groupName} // a directory that does not say who is in it
			}
			admins = append(admins, members...)
		case strings.HasPrefix(name, "#"):
			admins = append(admins, numbers[name])
		case !strings.HasPrefix(name, "!") && !strings.HasPrefix(name, "+"):
			admins = append(admins, name)
		}
	}
	slices.Sort(admins)
	// Every computer has root, so it says nothing about this one.
	return slices.DeleteFunc(slices.Compact(admins), func(a string) bool { return a == "" || a == "root" })
}

// localGroup reports whether a group is one that Linux systems make themselves, and that is often empty.
func localGroup(name string) bool {
	return name == "sudo" || name == "wheel" || name == "admin" || name == "root"
}
