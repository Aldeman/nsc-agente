// Pacote ajuda: botão "Pedir ajuda ao suporte" nas estações. O agente serve um formulário só em
// 127.0.0.1 (atalho no menu Iniciar); o usuário descreve o problema e o pedido vai ao Central com um
// retrato da máquina naquele momento (usuário, discos, memória, programas que mais consomem).
package ajuda

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"html"
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

const Endereco = "127.0.0.1:47871"

// Enviar manda o pedido ao Central (preenchido pelo laço)
type Enviar func(ctx context.Context, mensagem, contato string) error

type Servidor struct {
	token  string
	enviar Enviar
	mu     sync.Mutex
	ultimo time.Time
}

func Novo(enviar Enviar) *Servidor {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return &Servidor{token: hex.EncodeToString(b), enviar: enviar}
}

// Escutar sobe o servidor local (só loopback); porta ocupada = devolve o erro e o agente segue sem o botão
func (s *Servidor) Escutar(ctx context.Context) error {
	ln, err := net.Listen("tcp", Endereco)
	if err != nil {
		return err
	}
	srv := &http.Server{Handler: s, ReadHeaderTimeout: 10 * time.Second}
	go func() { <-ctx.Done(); _ = srv.Close() }()
	go func() {
		if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
			log.Printf("ajuda: %v", err)
		}
	}()
	return nil
}

const estilo = `<style>body{margin:0;background:#0f172a;color:#e2e8f0;font:15px/1.5 'Segoe UI',system-ui,sans-serif;display:flex;min-height:100vh;align-items:center;justify-content:center}
main{width:min(560px,92vw);background:#1e293b;border:1px solid #334155;border-radius:14px;padding:28px}h1{margin:0 0 6px;font-size:21px}p{color:#94a3b8;margin:0 0 18px}
label{display:block;font-size:13px;color:#cbd5e1;margin:14px 0 6px}textarea,input{width:100%;box-sizing:border-box;background:#0f172a;border:1px solid #475569;border-radius:8px;color:#e2e8f0;padding:10px;font:inherit}
textarea{min-height:130px}button{margin-top:18px;background:#1aa3d9;color:#fff;border:0;border-radius:8px;padding:11px 18px;font:inherit;font-weight:600;cursor:pointer}.ok{color:#4ade80}.erro{color:#f87171}</style>`

func pagina(corpo string) string {
	return `<!doctype html><html lang="pt-BR"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Pedir ajuda ao suporte</title>` + estilo + `</head><body><main>` + corpo + `</main></body></html>`
}

func (s *Servidor) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// só pelo endereço local (protege contra um site tentando usar o formulário via DNS rebinding)
	if r.Host != Endereco && r.Host != "localhost:47871" {
		http.Error(w, "proibido", http.StatusForbidden)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'")
	switch {
	case r.URL.Path == "/ajuda" && r.Method == http.MethodGet:
		fmt.Fprint(w, pagina(`<h1>Pedir ajuda ao suporte</h1><p>Descreva o que está acontecendo. O suporte recebe o pedido junto com as informações desta máquina.</p>
<form method="post" action="/ajuda"><input type="hidden" name="t" value="`+s.token+`">
<label for="m">O que está acontecendo?</label><textarea id="m" name="m" maxlength="2000" required autofocus></textarea>
<label for="c">Telefone ou ramal para contato (opcional)</label><input id="c" name="c" maxlength="100">
<button type="submit">Enviar pedido</button></form>`))
	case r.URL.Path == "/ajuda" && r.Method == http.MethodPost:
		r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
		if r.ParseForm() != nil || r.PostForm.Get("t") != s.token {
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, pagina(`<h1 class="erro">Formulário expirado</h1><p>Abra de novo pelo atalho "Pedir ajuda ao suporte".</p>`))
			return
		}
		msg := strings.TrimSpace(r.PostForm.Get("m"))
		if len(msg) < 3 {
			fmt.Fprint(w, pagina(`<h1 class="erro">Descreva o problema</h1><p><a href="/ajuda" style="color:#7dd3fc">Voltar</a></p>`))
			return
		}
		s.mu.Lock()
		cedo := time.Since(s.ultimo) < 30*time.Second
		if !cedo {
			s.ultimo = time.Now()
		}
		s.mu.Unlock()
		if cedo {
			fmt.Fprint(w, pagina(`<h1>Pedido já enviado</h1><p>Aguarde um instante antes de mandar outro.</p>`))
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 40*time.Second)
		defer cancel()
		if err := s.enviar(ctx, limitar(msg, 2000), limitar(strings.TrimSpace(r.PostForm.Get("c")), 100)); err != nil {
			fmt.Fprint(w, pagina(`<h1 class="erro">Não foi possível enviar</h1><p>`+html.EscapeString(limitar(err.Error(), 200))+`</p><p>Tente de novo em alguns minutos ou ligue para o suporte.</p>`))
			return
		}
		fmt.Fprint(w, pagina(`<h1 class="ok">Pedido enviado</h1><p>O suporte recebeu seu pedido e as informações desta máquina. Você pode fechar esta janela.</p>`))
	default:
		http.NotFound(w, r)
	}
}

func limitar(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
