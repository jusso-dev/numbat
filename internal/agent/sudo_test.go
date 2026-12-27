package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWhoCanActAsRootOnLinux(t *testing.T) {
	const passwd = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1::/:/usr/sbin/nologin\nalice:x:1000:1000::/home/alice:/bin/bash\nbob:x:1001:27::/home/bob:/bin/bash\ncarol:x:1002:1002::/home/carol:/bin/bash\n"
	groups := map[string]string{"sudo": "sudo:x:27:alice", "wheel": "wheel:x:10:", "ops": "ops:x:2000:carol,alice", `CORP\linux admins`: `CORP\linux admins:*:70001:`}
	const ubuntu = "Defaults\tenv_reset\nroot\tALL=(ALL:ALL) ALL\n%admin ALL=(ALL) ALL\n%sudo\tALL=(ALL:ALL) ALL\n"
	for name, tc := range map[string]struct{ rules, passwd, want string }{
		"the sudo group, by either way of being in it": {ubuntu, passwd, "alice bob"},
		"an account made for the cloud":                {"%wheel ALL=(ALL) ALL\n# User rules for azureuser\nazureuser ALL=(ALL) NOPASSWD:ALL\n", passwd, "azureuser"},
		"a space before the command":                   {"rocky\tALL=(ALL)\tNOPASSWD: ALL\n", passwd, "rocky"},
		"several at once":                              {"alice, carol ALL = (root) NOPASSWD: SETENV: ALL\n", passwd, "alice carol"},
		"a line that goes on":                          {"alice \\\n  ALL=(ALL) \\\n  ALL\n", passwd, "alice"},
		"an alias":                                     {"User_Alias OPS = alice, %ops\nOPS ALL=(ALL) ALL\n", passwd, "alice carol"},
		"no account named, which means root":           {"carol ALL=ALL\n", passwd, "carol"},
		"one command is not everything":                {"carol ALL=(ALL) NOPASSWD: /usr/bin/systemctl restart nginx, /usr/bin/ls\n", passwd, ""},
		"another account is not root":                  {"carol ALL=(postgres) NOPASSWD: ALL\n", passwd, ""},
		"by number":                                    {"#1002 ALL=(ALL) ALL\n", passwd, "carol"},
		"everyone":                                     {"ALL ALL=(ALL) NOPASSWD: ALL\n", passwd, "Everyone"},
		"everyone who knows the password of root":      {"Defaults targetpw\nALL   ALL=(ALL) ALL\n", passwd, ""},
		"a group in Active Directory":                  {`%CORP\\linux\ admins ALL=(ALL) ALL` + "\n", passwd, `CORP\linux admins`},
		"a second account with the number of root":     {"", passwd + "toor:x:0:0::/root:/bin/sh\n", "toor"},
		"everyone, with their own password":            {"ALL ALL=(ALL) ALL\n", passwd, "Everyone"},
		"SELinux options":                              {"%sudo ALL=(ALL) TYPE=sysadm_t ROLE=sysadm_r ALL\n", passwd, "alice bob"},
		"a folder to run in":                           {"carol ALL=(ALL) CWD=* NOPASSWD: ALL\n", passwd, "carol"},
		"a comment after the rule":                     {"carol ALL=(ALL) NOPASSWD:ALL # for ansible, ALL=1\n", passwd, "carol"},
		"an alias for root":                            {"Runas_Alias OP = root, operator\ncarol ALL=(OP) NOPASSWD: ALL\n", passwd, "carol"},
		"an alias for every command":                   {"Cmnd_Alias ANY = ALL\ncarol ALL=(ALL) ANY\n", passwd, "carol"},
		"an alias that is not every command":           {"Cmnd_Alias WEB = /usr/bin/systemctl restart nginx\ncarol ALL=(ALL) WEB\n", passwd, ""},
		"several aliases on a line":                    {"User_Alias A = alice : B = carol\nB ALL=(ALL) ALL\n", passwd, "carol"},
		"an alias that contains itself":                {"User_Alias A = A, carol\nA ALL=(ALL) ALL\n", passwd, "carol"},
		"a comment, and a folder":                      {"# alice ALL=(ALL) ALL\n@includedir /etc/sudoers.d\n#includedir /etc/sudoers.d\n", passwd, ""},
	} {
		got := sudoAdmins(tc.rules, tc.passwd, func(g string) string { return groups[g] })
		if strings.Join(got, " ") != tc.want {
			t.Errorf("%s: got %q, want %q", name, got, tc.want)
		}
	}
}

func TestSudoRulesAreReadTheWaySudoDoes(t *testing.T) {
	root := t.TempDir()
	if rules, err := sudoRules(root); err != nil || rules != "" {
		t.Errorf("a computer without sudo: %q %v", rules, err)
	}
	write := func(path, body string) {
		t.Helper()
		path = filepath.Join(root, path)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	admins := func() string {
		t.Helper()
		rules, err := sudoRules(root)
		if err != nil {
			t.Fatal(err)
		}
		return strings.Join(sudoAdmins(rules, "", func(string) string { return "" }), " ")
	}
	for _, name := range []string{"90-cloud", "old.bak", "edit~"} {
		write("etc/sudoers.d/"+name, "from-"+name+" ALL=(ALL) ALL\n")
	}
	// SUSE 16 comes with this, and leaves /etc for the people who run it.
	write("usr/etc/sudoers", "Defaults targetpw   # ask for the password of root\nALL   ALL=(ALL) ALL   # only with targetpw\n@includedir /usr/etc/sudoers.d\n@includedir /etc/sudoers.d\n")
	if got := admins(); got != "from-90-cloud" {
		t.Errorf("SUSE 16: %q", got)
	}
	write("etc/sudoers", "@includedir /etc/sudoers.d\n#include sudoers.local\n@include /etc/sudoers.missing\n@include /etc/sudoers\n")
	write("etc/sudoers.local", "from-include ALL=(ALL) ALL")
	if got := admins(); got != "from-90-cloud from-include" {
		t.Errorf("%q", got)
	}
}
