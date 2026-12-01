//go:build windows

package coleta

import (
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	procGetSystemTimes       = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetSystemTimes")
	procGlobalMemoryStatusEx = windows.NewLazySystemDLL("kernel32.dll").NewProc("GlobalMemoryStatusEx")
	procGetProcessMemoryInfo = windows.NewLazySystemDLL("kernel32.dll").NewProc("K32GetProcessMemoryInfo")
)

type memoryStatusEx struct {
	Length               uint32
	MemoryLoad           uint32
	TotalPhys            uint64
	AvailPhys            uint64
	TotalPageFile        uint64
	AvailPageFile        uint64
	TotalVirtual         uint64
	AvailVirtual         uint64
	AvailExtendedVirtual uint64
}

type processMemoryCounters struct {
	Cb                         uint32
	PageFaultCount             uint32
	PeakWorkingSetSize         uintptr
	WorkingSetSize             uintptr
	QuotaPeakPagedPoolUsage    uintptr
	QuotaPagedPoolUsage        uintptr
	QuotaPeakNonPagedPoolUsage uintptr
	QuotaNonPagedPoolUsage     uintptr
	PagefileUsage              uintptr
	PeakPagefileUsage          uintptr
}

func ft(f windows.Filetime) uint64 { return uint64(f.HighDateTime)<<32 | uint64(f.LowDateTime) }

func amostrar() (*amostra, error) {
	a := &amostra{em: time.Now(), procs: map[uint32]procAmostra{}}
	var ocioso, nucleo, usuario windows.Filetime
	if r, _, err := procGetSystemTimes.Call(uintptr(unsafe.Pointer(&ocioso)), uintptr(unsafe.Pointer(&nucleo)), uintptr(unsafe.Pointer(&usuario))); r == 0 {
		return nil, err
	}
	// o tempo de núcleo inclui o ocioso
	a.total = ft(nucleo) + ft(usuario)
	a.ocupado = a.total - ft(ocioso)

	m := memoryStatusEx{Length: uint32(unsafe.Sizeof(memoryStatusEx{}))}
	if r, _, err := procGlobalMemoryStatusEx.Call(uintptr(unsafe.Pointer(&m))); r == 0 {
		return nil, err
	}
	a.memTotal, a.memUsada = m.TotalPhys, m.TotalPhys-m.AvailPhys

	a.discos = volumesFixos()
	processos(a.procs)
	return a, nil
}

// unidades fixas (C:, D:...): sem rede, sem pendrive, sem CD
func volumesFixos() []VolumeUso {
	r := []VolumeUso{}
	buf := make([]uint16, 512)
	n, err := windows.GetLogicalDriveStrings(uint32(len(buf)), &buf[0])
	if err != nil || n == 0 || int(n) > len(buf) {
		return r
	}
	for _, raiz := range strings.Split(strings.TrimRight(windows.UTF16ToString(buf[:n]), "\x00"), "\x00") {
		if raiz == "" {
			continue
		}
		p, err := windows.UTF16PtrFromString(raiz)
		if err != nil || windows.GetDriveType(p) != windows.DRIVE_FIXED {
			continue
		}
		var livre, total, livreTotal uint64
		if windows.GetDiskFreeSpaceEx(p, &livre, &total, &livreTotal) != nil || total == 0 {
			continue
		}
		r = append(r, VolumeUso{Unidade: strings.TrimRight(raiz, `\`), TotalBytes: total, LivreBytes: livreTotal})
	}
	return r
}

func processos(m map[uint32]procAmostra) {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return
	}
	defer windows.CloseHandle(snap)
	var e windows.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	for err = windows.Process32First(snap, &e); err == nil; err = windows.Process32Next(snap, &e) {
		if e.ProcessID == 0 { // "System Idle Process"
			continue
		}
		h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, e.ProcessID)
		if err != nil {
			continue
		}
		var criado, saiu, nucleo, usuario windows.Filetime
		p := procAmostra{nome: windows.UTF16ToString(e.ExeFile[:])}
		if windows.GetProcessTimes(h, &criado, &saiu, &nucleo, &usuario) == nil {
			p.cpu = time.Duration(ft(nucleo)+ft(usuario)) * 100 // unidades de 100 ns
		}
		c := processMemoryCounters{Cb: uint32(unsafe.Sizeof(processMemoryCounters{}))}
		if r, _, _ := procGetProcessMemoryInfo.Call(uintptr(h), uintptr(unsafe.Pointer(&c)), uintptr(c.Cb)); r != 0 {
			p.memoria = uint64(c.WorkingSetSize)
		}
		windows.CloseHandle(h)
		m[e.ProcessID] = p
	}
}
