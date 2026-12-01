package coleta

import (
	"context"
	"math"
	"runtime"
	"sort"
	"sync"
	"time"
)

// Recursos da máquina (Monitoramento > Recursos das máquinas): CPU média desde a coleta anterior,
// memória e discos no momento e os programas que mais usam CPU e memória. A cada 5 minutos; só
// fatos — quem decide se está alto e avisa é o Central.

type VolumeUso struct {
	Unidade    string `json:"unidade"`
	TotalBytes uint64 `json:"totalBytes"`
	LivreBytes uint64 `json:"livreBytes"`
}

type ProcessoUso struct {
	Nome         string  `json:"nome"`
	Quantidade   int     `json:"quantidade"` // processos com esse nome (ex.: o navegador abre vários)
	CPU          float64 `json:"cpu"`        // % da máquina inteira
	MemoriaBytes uint64  `json:"memoriaBytes"`
}

type Recursos struct {
	CPU          float64       `json:"cpu"` // % médio no intervalo
	Nucleos      int           `json:"nucleos"`
	IntervaloSeg int           `json:"intervaloSeg"`
	MemTotal     uint64        `json:"memTotal"`
	MemUsada     uint64        `json:"memUsada"`
	Discos       []VolumeUso   `json:"discos"`
	TopCPU       []ProcessoUso `json:"topCpu"`
	TopMemoria   []ProcessoUso `json:"topMemoria"`
}

// amostra: contadores acumulados (CPU) + o instante; a diferença entre duas dá a média do intervalo
type amostra struct {
	em       time.Time
	ocupado  uint64 // tempo de CPU ocupado, em qualquer unidade (a mesma de total)
	total    uint64
	memTotal uint64
	memUsada uint64
	discos   []VolumeUso
	procs    map[uint32]procAmostra
}

type procAmostra struct {
	nome    string
	cpu     time.Duration // acumulado desde que o processo começou
	memoria uint64
}

var (
	recursosMu       sync.Mutex
	recursosAnterior *amostra
)

const topProcessos = 5

func recursos(ctx context.Context) (any, error) {
	recursosMu.Lock()
	defer recursosMu.Unlock()
	ant := recursosAnterior
	// primeira coleta (ou anterior velha demais, ex.: a máquina dormiu): mede numa janela curta
	if ant == nil || time.Since(ant.em) > 30*time.Minute {
		a, err := amostrar()
		if err != nil {
			return nil, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(3 * time.Second):
		}
		ant = a
	}
	atual, err := amostrar()
	if err != nil {
		return nil, err
	}
	recursosAnterior = atual
	return calcularRecursos(ant, atual, runtime.NumCPU()), nil
}

func calcularRecursos(ant, atual *amostra, nucleos int) Recursos {
	r := Recursos{Nucleos: nucleos, MemTotal: atual.memTotal, MemUsada: atual.memUsada, Discos: atual.discos,
		IntervaloSeg: int(atual.em.Sub(ant.em).Round(time.Second) / time.Second), TopCPU: []ProcessoUso{}, TopMemoria: []ProcessoUso{}}
	if r.Discos == nil {
		r.Discos = []VolumeUso{}
	}
	if atual.total > ant.total && atual.ocupado >= ant.ocupado {
		r.CPU = arred(100 * float64(atual.ocupado-ant.ocupado) / float64(atual.total-ant.total))
	}
	parede := atual.em.Sub(ant.em)
	porNome := map[string]*ProcessoUso{}
	for pid, p := range atual.procs {
		x := porNome[p.nome]
		if x == nil {
			x = &ProcessoUso{Nome: limitar(p.nome, 120)}
			porNome[p.nome] = x
		}
		x.Quantidade++
		x.MemoriaBytes += p.memoria
		// processo que já existia (mesmo PID e nome): a diferença é o que ele usou no intervalo
		if q, ok := ant.procs[pid]; ok && q.nome == p.nome && p.cpu >= q.cpu && parede > 0 && nucleos > 0 {
			x.CPU += 100 * float64(p.cpu-q.cpu) / (float64(parede) * float64(nucleos))
		}
	}
	lista := make([]ProcessoUso, 0, len(porNome))
	for _, x := range porNome {
		x.CPU = math.Min(arred(x.CPU), 100)
		lista = append(lista, *x)
	}
	sort.Slice(lista, func(i, j int) bool {
		return lista[i].CPU > lista[j].CPU || (lista[i].CPU == lista[j].CPU && lista[i].Nome < lista[j].Nome)
	})
	for _, x := range lista {
		if len(r.TopCPU) == topProcessos || x.CPU < 0.5 {
			break
		}
		r.TopCPU = append(r.TopCPU, x)
	}
	sort.Slice(lista, func(i, j int) bool {
		return lista[i].MemoriaBytes > lista[j].MemoriaBytes || (lista[i].MemoriaBytes == lista[j].MemoriaBytes && lista[i].Nome < lista[j].Nome)
	})
	for _, x := range lista {
		if len(r.TopMemoria) == topProcessos || x.MemoriaBytes == 0 {
			break
		}
		r.TopMemoria = append(r.TopMemoria, x)
	}
	return r
}

func arred(v float64) float64 { return math.Round(v*10) / 10 }
