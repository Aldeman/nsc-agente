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
