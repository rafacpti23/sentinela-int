package server

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// O awk do updatesPreviewScript sobre a saída real do "apt-get -s upgrade" (Ubuntu 26.04).
func TestUpdatesPreviewApt(t *testing.T) {
	if _, err := exec.LookPath("awk"); err != nil {
		t.Skip("sem awk")
	}
	bin := t.TempDir()
	sample, _ := filepath.Abs("testdata/apt-upgrade-s.txt")
	fake := "#!/bin/sh\ncase \"$*\" in *-s*) cat " + sample + ";; esac\n"
	os.WriteFile(filepath.Join(bin, "apt-get"), []byte(fake), 0o755)
	os.WriteFile(filepath.Join(bin, "systemctl"), []byte("#!/bin/sh\necho inactive\n"), 0o755)
	os.WriteFile(filepath.Join(bin, "timeout"), []byte("#!/bin/sh\nshift; exec \"$@\"\n"), 0o755)
	os.WriteFile(filepath.Join(bin, "find"), []byte("#!/bin/sh\necho x\n"), 0o755) // listas recentes: sem update
	cmd := exec.Command("sh", "-c", updatesPreviewScript)
	cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"))
	out, _ := cmd.CombinedOutput()
	u := parseUpdatesPreview(string(out))
	pkgs := u.Packages
	if u.Manager != "apt" || len(pkgs) != 120 || u.FreeMB == nil || *u.FreeMB <= 0 || u.Running {
		t.Fatalf("%+v\n%s", u, out)
	}
	by := map[string]updPkg{}
	for _, p := range pkgs {
		by[p.Name] = p
	}
	if p := by["libc6"]; p.Current != "2.43-2ubuntu2.3" || p.New != "2.43-2ubuntu2.7" || p.Sensitive == "" {
		t.Errorf("libc6: %+v", p)
	}
	if by["openssh-server"].Sensitive == "" || by["diffutils"].Sensitive != "" {
		t.Error("sensíveis")
	}
	if _, ok := by["motd-news-config"]; ok {
		t.Error("pacote sem -security entrou")
	}
}

func TestUpdatesScripts(t *testing.T) {
	for _, want := range []string{"--only-upgrade", "--no-remove", "--force-confold", "NEEDRESTART_MODE=l", "apt-get -s", "dpkg --force-confdef --force-confold --configure -a", "trap", "needrestart -b -r l", "UCF_FORCE_CONFFOLD=1"} {
		if !strings.Contains(upgradeStartScript, want) {
			t.Errorf("sem %q", want)
		}
	}
	for _, bad := range []string{"reboot", "shutdown", "dist-upgrade", "autoremove", "%!"} {
		if strings.Contains(upgradeStartScript, bad) {
			t.Errorf("tem %q", bad)
		}
	}
	for _, p := range []string{"libc6", "g++-14", "python3.12", "libstdc++6"} {
		if !rePkg.MatchString(p) {
			t.Errorf("%q recusado", p)
		}
	}
	for _, p := range []string{"-y", "a b", "a;b", "$(id)", "A", ""} {
		if rePkg.MatchString(p) {
			t.Errorf("%q aceito", p)
		}
	}
}

func TestUpdatesPreviewParse(t *testing.T) {
	u := parseUpdatesPreview("J\trunning\nSENTINELA_OK\n")
	if !u.Running || len(u.Packages) != 0 {
		t.Errorf("%+v", u)
	}
	u = parseUpdatesPreview("Q\t99\t2026-11-26T10:00\nD\t0\t80\nM\tapt\nP\tlibc6\t1\t2\nP\tlibc6\t1\t2\nP\tBAD NAME\t1\t2\n")
	if u.LastRC == nil || *u.LastRC != 99 || u.FreeMB == nil || *u.FreeMB != 0 || *u.BootMB != 80 || len(u.Packages) != 1 {
		t.Errorf("%+v", u)
	}
}

// O ensaio (sem --no-remove) mostra Remv; o awk tira o ":amd64".
func TestUpdatesSimParse(t *testing.T) {
	bin := t.TempDir()
	os.WriteFile(filepath.Join(bin, "apt-get"), []byte("#!/bin/sh\ncase \"$*\" in *--no-remove*) exit 9;; esac\nprintf 'Inst libc6:amd64 [1] (2)\\nInst curl [1] (2)\\nRemv velho:amd64 [1]\\n'\n"), 0o755)
	d := t.TempDir()
	os.WriteFile(filepath.Join(d, "agent"), []byte("curl\n"), 0o600)
	cmd := exec.Command("sh", "-c", upgradeSimScript, "sh", d)
	cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"))
	out, _ := cmd.CombinedOutput()
	if !strings.Contains(string(out), "I\tlibc6\n") || !strings.Contains(string(out), "X\tvelho\n") {
		t.Errorf("%s", out)
	}
}
