package coleta

import (
	"encoding/json"
	"testing"
)

func TestMascarar(t *testing.T) {
	var v, m any
	_ = json.Unmarshal([]byte(`{"a":1,"b":{"c":2,"d":3},"l":[{"x":1,"y":2},{"x":3}],"z":null}`), &v)
	_ = json.Unmarshal([]byte(`{"b":{"c":true},"l":{"x":true},"z":true,"falta":true}`), &m)
	b, _ := json.Marshal(mascarar(v, m))
	if string(b) != `{"b":{"c":2},"l":[{"x":1},{"x":3}]}` {
		t.Error(string(b))
	}
	if mascarar(v, nil) == nil || mascarar(v, false) != nil {
		t.Error("nil = tudo; false = nada")
	}
}
