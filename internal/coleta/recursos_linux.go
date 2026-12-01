//go:build linux

package coleta

import (
	"bufio"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// sistemas de arquivos "de verdade" (fora tmpfs, overlay, squashfs dos snaps etc.)
var fsReais = map[string]bool{"ext2": true, "ext3": true, "ext4": true, "xfs": true, "btrfs": true, "zfs": true, "f2fs": true, "jfs": true, "reiserfs": true, "vfat": true, "exfat": true, "ntfs": true, "ntfs3": true}

const tiquesPorSegundo = 100 // USER_HZ: 100 em todo Linux comum

func amostrar() (*amostra, error) {
	a := &amostra{em: time.Now(), procs: map[uint32]procAmostra{}}
	b, err := os.ReadFile("/proc/stat")
	if err != nil {
		return nil, err
	}
	linha, _, _ := strings.Cut(string(b), "\n")
	if c := strings.Fields(linha); len(c) > 5 && c[0] == "cpu" {
		for i, v := range c[1:] {
			n, _ := strconv.ParseUint(v, 10, 64)
			if i >= 8 { // guest e guest_nice já estão dentro de user/nice
				break
			}
			a.total += n
			if i != 3 && i != 4 { // idle e iowait
				a.ocupado += n
			}
		}
	}
	a.memTotal, a.memUsada = memoriaLinux()
	a.discos = volumesLinux()
	processosLinux(a.procs)
	return a, nil
}

func memoriaLinux() (total, usada uint64) {
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return 0, 0
	}
	defer f.Close()
	var disp uint64
	s := bufio.NewScanner(f)
	for s.Scan() {
		c := strings.Fields(s.Text())
		if len(c) < 2 {
			continue
		}
		n, _ := strconv.ParseUint(c[1], 10, 64)
		switch c[0] {
		case "MemTotal:":
			total = n * 1024
		case "MemAvailable:":
			disp = n * 1024
		}
	}
	if disp > total {
		disp = total
	}
	return total, total - disp
}

func volumesLinux() []VolumeUso {
	r := []VolumeUso{}
	b, err := os.ReadFile("/proc/mounts")
	if err != nil {
		return r
	}
	vistos := map[string]bool{}
	for _, l := range strings.Split(string(b), "\n") {
		c := strings.Fields(l)
		if len(c) < 3 || !fsReais[c[2]] || vistos[c[0]] {
			continue
		}
		var st syscall.Statfs_t
		if syscall.Statfs(c[1], &st) != nil || st.Blocks == 0 {
			continue
		}
		vistos[c[0]] = true
		ponto := strings.ReplaceAll(c[1], `\040`, " ")
		r = append(r, VolumeUso{Unidade: limitar(ponto, 120), TotalBytes: st.Blocks * uint64(st.Bsize), LivreBytes: st.Bavail * uint64(st.Bsize)})
		if len(r) == 20 {
			break
		}
	}
	return r
}

func processosLinux(m map[uint32]procAmostra) {
	pagina := uint64(os.Getpagesize())
	dirs, _ := filepath.Glob("/proc/[0-9]*")
	for _, d := range dirs {
		pid, err := strconv.ParseUint(filepath.Base(d), 10, 32)
		if err != nil {
			continue
		}
		b, err := os.ReadFile(d + "/stat")
		if err != nil {
			continue
		}
		// "pid (nome) estado ..." — o nome pode ter espaço e parêntese: corta no último ")"
		s := string(b)
		i, j := strings.IndexByte(s, '('), strings.LastIndexByte(s, ')')
		if i < 0 || j < i {
			continue
		}
		c := strings.Fields(s[j+1:])
		if len(c) < 13 {
			continue
		}
		ut, _ := strconv.ParseUint(c[11], 10, 64)
		st, _ := strconv.ParseUint(c[12], 10, 64)
		p := procAmostra{nome: s[i+1 : j], cpu: time.Duration(ut+st) * time.Second / tiquesPorSegundo}
		if sm, err := os.ReadFile(d + "/statm"); err == nil {
			if f := strings.Fields(string(sm)); len(f) > 1 {
				rss, _ := strconv.ParseUint(f[1], 10, 64)
				p.memoria = rss * pagina
			}
		}
		m[uint32(pid)] = p
	}
}
