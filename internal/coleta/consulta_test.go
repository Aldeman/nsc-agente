package coleta

import "testing"

func TestValidarConsulta(t *testing.T) {
	ok := Consulta{Tipos: []string{"proxy", "ids"}, Campo: "ip", Termo: "192.168.0.6", Desde: "2026-11-26T10:00:00-03:00", Ate: "2026-11-26T12:00:00-03:00", Limite: 200}
	if err := ok.Validar(); err != nil {
		t.Fatal(err)
	}
	ruins := []func(c *Consulta){
		func(c *Consulta) { c.Tipos = []string{"shell"} },
		func(c *Consulta) { c.Campo = "comando" },
		func(c *Consulta) { c.Termo = `10.0.0.1"} |= "x` },
		func(c *Consulta) { c.Campo, c.Termo = "dominio", `x.com"} or {job="` },
		func(c *Consulta) { c.Campo, c.Termo = "usuario", `a" |~ ".*` },
		func(c *Consulta) { c.Campo, c.Termo = "mac", "AA:BB:CC:DD:EE:FF" }, // o Central manda em minúsculas
		func(c *Consulta) { c.Desde = "2026-11-01T00:00:00-03:00" },         // mais de 7 dias
		func(c *Consulta) { c.Limite = 5000 },
	}
	for i, mexe := range ruins {
		c := ok
		c.Tipos = append([]string(nil), ok.Tipos...)
		mexe(&c)
		if c.Validar() == nil {
			t.Errorf("caso %d deveria ser recusado: %+v", i, c)
		}
	}
	d := ok
	d.Campo, d.Termo = "dominio", "anydesk.com"
	if err := d.Validar(); err != nil {
		t.Error(err)
	}
	u := ok
	u.Campo, u.Termo = "usuario", `EMPRESA\felipe`
	if err := u.Validar(); err != nil {
		t.Error(err)
	}
}

func TestConsultaEstacao(t *testing.T) {
	base := ConsultaEstacao{Campo: "dominio", Termo: "anydesk.com", Desde: "2026-11-26T10:00:00-03:00", Ate: "2026-11-26T12:00:00-03:00", Limite: 50}
	if err := base.Validar(); err != nil {
		t.Fatal(err)
	}
	for _, f := range []func(c *ConsultaEstacao){
		func(c *ConsultaEstacao) { c.Campo = "usuario" },
		func(c *ConsultaEstacao) { c.Termo = "a b" },
		func(c *ConsultaEstacao) { c.Campo, c.Termo = "ip", "1.2.3" },
		func(c *ConsultaEstacao) { c.Limite = 500 },
	} {
		c := base
		f(&c)
		if c.Validar() == nil {
			t.Errorf("deveria recusar %+v", c)
		}
	}
	evs := []map[string]string{
		{"EventID": "22", "QueryName": "relay-1.anydesk.com", "QueryResults": "::ffff:5.6.7.8;", "Image": `C:\x\AnyDesk.exe`, "User": `PC\ana`, "UtcTime": "2026-11-26 13:10:00.000"},
		{"EventID": "22", "QueryName": "boot.anydesk.com.", "Image": `C:\x\AnyDesk.exe`, "User": `PC\ana`, "UtcTime": "2026-11-26 13:05:00.000"},
		{"EventID": "22", "QueryName": "naoanydesk.com", "Image": `C:\x\outro.exe`, "UtcTime": "2026-11-26 13:00:00.000"},
		{"EventID": "3", "DestinationIp": "5.6.7.8", "DestinationPort": "443", "Image": `C:\w\mshta.exe`, "User": `PC\joao`, "UtcTime": "2026-11-26 13:20:00.000"},
	}
	r := agregarConsulta(base, evs)
	if len(r) != 1 || r[0].Vezes != 2 || r[0].Primeiro != "2026-11-26 13:05:00.000" || r[0].Ultimo != "2026-11-26 13:10:00.000" {
		t.Fatalf("%+v", r)
	}
	ip := base
	ip.Campo, ip.Termo = "ip", "5.6.7.8"
	r = agregarConsulta(ip, evs)
	if len(r) != 2 {
		t.Fatalf("%+v", r)
	}
	vias := map[string]string{}
	for _, p := range r {
		vias[p.Programa] = p.Via + " " + p.Exemplo
	}
	if vias[`C:\x\AnyDesk.exe`] != "dns relay-1.anydesk.com" || vias[`C:\w\mshta.exe`] != "conexao 5.6.7.8:443" {
		t.Fatalf("%v", vias)
	}
}
