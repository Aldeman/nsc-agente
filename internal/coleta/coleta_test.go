package coleta

import "testing"

func TestHashEstavel(t *testing.T) {
	a, _, _ := Hash(map[string]any{"b": 1, "a": []string{"x"}})
	b, _, _ := Hash(map[string]any{"a": []string{"x"}, "b": 1})
	if a != b || len(a) != 64 {
		t.Fatalf("hash depende da ordem das chaves: %s %s", a, b)
	}
	c, _, _ := Hash(map[string]any{"a": []string{"y"}, "b": 1})
	if a == c {
		t.Fatal("conteúdo diferente com o mesmo hash")
	}
}

func TestLimitar(t *testing.T) {
	if limitar("ação", 2) != "aç" {
		t.Fatal("limitar corta por caractere, não por byte")
	}
}
