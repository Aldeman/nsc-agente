package backup

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Ponta a ponta com o restic de verdade (do cache do deploy/ferramentas.sh): certificado da estação
// no --tls-client-cert, CA própria, repositório criado na 1ª vez, backup, resumo e restauração.
// O servidor aqui é um REST mínimo com mTLS obrigatório (o do Central é testado no lado do Node).
func TestPontaAPontaComRestic(t *testing.T) {
	bin := os.Getenv("RESTIC_BIN")
	if bin == "" {
		bin = filepath.Join(os.Getenv("HOME"), ".cache/nscontrol-central/ferramentas/restic-"+ResticVersao+"-linux-amd64")
	}
	if _, err := os.Stat(bin); err != nil {
		t.Skip("sem o restic (deploy/ferramentas.sh)")
	}
	ca, caKey := novaCA(t)
	pasta := t.TempDir()
	// credencial da estação no formato que o agente guarda (EC PRIVATE KEY + certificado)
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "estacao"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}, ca, &k.PublicKey, caKey)
	kd, _ := x509.MarshalECPrivateKey(k)
	_ = os.WriteFile(filepath.Join(pasta, "certificado.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	_ = os.WriteFile(filepath.Join(pasta, "chave.pem"), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd}), 0o600)

	repo := t.TempDir()
	// como o nginx: certificado opcional no TLS e 401 sem ele
	rest := http.StripPrefix("/v1/backup/repo", restMinimo(repo))
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			http.Error(w, "certificado obrigatório", http.StatusUnauthorized)
			return
		}
		rest.ServeHTTP(w, r)
	}))
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	srvDer, _ := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}, ca, &caKey.PublicKey, caKey)
	srv.TLS = &tls.Config{ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: pool, Certificates: []tls.Certificate{{Certificate: [][]byte{srvDer}, PrivateKey: caKey}}}
	srv.StartTLS()
	defer srv.Close()

	// a conexão do agente: CA própria e o certificado sempre apresentado (GetClientCertificate, como no cliente)
	credencial, err := tls.LoadX509KeyPair(filepath.Join(pasta, "certificado.pem"), filepath.Join(pasta, "chave.pem"))
	if err != nil {
		t.Fatal(err)
	}
	transporte := func(comCert bool) http.RoundTripper {
		return &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			if !comCert {
				return &tls.Certificate{}, nil
			}
			return &credencial, nil
		}}}
	}
	g := Novo(Ambiente{Pasta: pasta, Central: srv.URL, Transporte: transporte(true), SO: "linux", Restic: bin})
	// os dados do teste ficam em /tmp, que está nas exclusões padrão do Linux
	padrao := exclusoesPadrao["linux"]
	exclusoesPadrao["linux"] = nil
	defer func() { exclusoesPadrao["linux"] = padrao }()
	dados := t.TempDir()
	_ = os.WriteFile(filepath.Join(dados, "contrato.txt"), []byte("conteudo-123"), 0o644)
	_ = os.WriteFile(filepath.Join(dados, "lixo.iso"), []byte("nao-copiar"), 0o644)
	_ = os.WriteFile(filepath.Join(dados, "!000 Contas [isca].xlsx"), []byte("isca"), 0o644)
	g.amb.Ignorar = func() []string { return []string{filepath.Join(dados, "!000 Contas [isca].xlsx")} }
	if err := g.Definir("h", &Plano{Ligado: true, Pastas: []string{dados}, Exclusoes: []string{"*.iso"}, Horario: "22:00", Senha: "senha-do-repositorio-bem-longa"}, time.Now()); err != nil {
		t.Fatal(err)
	}
	r := g.Executar(context.Background(), "manual")
	if !r.Sucesso || r.Snapshot == "" || r.ArquivosNovos == nil || *r.ArquivosNovos != 1 {
		t.Fatalf("backup: %+v novos=%d total=%d", r, *r.ArquivosNovos, *r.ArquivosTotal)
	}
	// segunda vez: repositório já existe, nada novo
	r2 := g.Executar(context.Background(), "agendado")
	if !r2.Sucesso || *r2.ArquivosNovos != 0 {
		t.Fatalf("segundo backup: %+v", r2)
	}
	// restaurar: precisa de pasta gravável (o padrão é /var/restaurado-nscontrol)
	destinoBase := t.TempDir()
	velho := pastaRestauracaoLinux
	pastaRestauracaoLinux = destinoBase
	defer func() { pastaRestauracaoLinux = velho }()
	rr := g.Restaurar(context.Background(), r.Snapshot, []string{filepath.ToSlash(filepath.Join(dados, "contrato.txt"))})
	if !rr.Sucesso {
		t.Fatalf("restauração: %+v", rr)
	}
	b, err := os.ReadFile(filepath.Join(rr.Destino, dados, "contrato.txt"))
	if err != nil || string(b) != "conteudo-123" {
		t.Fatalf("arquivo restaurado: %q %v", b, err)
	}
	// a chave da estação não fica em arquivo para o restic
	if _, err := os.Stat(filepath.Join(pasta, "backup", "cliente.pem")); err == nil {
		t.Fatal("cópia da chave em disco")
	}
	// sem certificado o servidor recusa
	g.amb.Transporte = transporte(false)
	if r3 := g.Executar(context.Background(), "manual"); r3.Sucesso {
		t.Fatal("sem certificado devia falhar")
	}
}

func novaCA(t *testing.T) (*x509.Certificate, *ecdsa.PrivateKey) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "CA de teste"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}, &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "CA de teste"}}, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c, k
}

// REST do restic, mínimo (arquivos numa pasta; listagem v2)
func restMinimo(raiz string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := strings.Trim(r.URL.Path, "/")
		if p == "" && r.Method == http.MethodPost {
			for _, d := range []string{"data", "keys", "locks", "snapshots", "index"} {
				_ = os.MkdirAll(filepath.Join(raiz, d), 0o700)
			}
			return
		}
		partes := strings.Split(p, "/")
		arq := filepath.Join(raiz, filepath.Join(partes...))
		switch {
		case r.Method == http.MethodGet && len(partes) == 1 && p != "config":
			itens := []map[string]any{}
			es, _ := os.ReadDir(arq)
			for _, e := range es {
				i, _ := e.Info()
				itens = append(itens, map[string]any{"name": e.Name(), "size": i.Size()})
			}
			w.Header().Set("Content-Type", "application/vnd.x.restic.rest.v2")
			_ = json.NewEncoder(w).Encode(itens)
		case r.Method == http.MethodGet || r.Method == http.MethodHead:
			if _, err := os.Stat(arq); err != nil {
				http.NotFound(w, r)
				return
			}
			http.ServeFile(w, r, arq)
		case r.Method == http.MethodPost:
			b, _ := io.ReadAll(r.Body)
			_ = os.WriteFile(arq, b, 0o600)
		case r.Method == http.MethodDelete:
			_ = os.Remove(arq)
		}
	})
}
