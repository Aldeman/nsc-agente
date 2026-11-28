package coleta

import "testing"

func TestLerChavesBitLocker(t *testing.T) {
	chave := "123456-234567-345678-456789-567890-678901-789012-890123"
	id := "{01234567-89AB-CDEF-0123-456789ABCDEF}"
	um, err := lerChavesBitLocker([]byte(`{"volume":"C:","id":"` + id + `","chave":"` + chave + `"}`))
	if err != nil || len(um) != 1 || um[0].Volume != "C:" {
		t.Fatalf("objeto único: %v %v", um, err)
	}
	l, err := lerChavesBitLocker([]byte(`[{"volume":"C:","id":"` + id + `","chave":"` + chave + `"},{"volume":"D:","id":"x","chave":"lixo"}]`))
	if err != nil || len(l) != 1 {
		t.Fatalf("lista com item inválido descartado: %v %v", l, err)
	}
	v, err := lerChavesBitLocker([]byte("  "))
	if err != nil || v == nil || len(v) != 0 {
		t.Fatalf("vazio: %v %v", v, err)
	}
}
