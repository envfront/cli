package dotenv

import (
	"reflect"
	"testing"
)

func TestParse(t *testing.T) {
	in := `# comment
export API_URL=https://api.example.com
PLAIN=hello world # trailing comment
HASH_IN_VALUE=a#b
EMPTY=
SINGLE='it''s raw \n'
DOUBLE="line1\nline2 \"q\" \\ $x"
MULTI="first
second"
  SPACED  =  value  
`
	got, err := ParseString(in)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"API_URL":       "https://api.example.com",
		"PLAIN":         "hello world",
		"HASH_IN_VALUE": "a#b",
		"EMPTY":         "",
		"SINGLE":        "it",
		"DOUBLE":        "line1\nline2 \"q\" \\ $x",
		"MULTI":         "first\nsecond",
		"SPACED":        "value",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %#v\nwant %#v", got, want)
	}
}

func TestParseErrors(t *testing.T) {
	for _, in := range []string{"NOEQUALS", "=novalue", `A="unterminated`, "B='unterminated"} {
		if _, err := ParseString(in); err == nil {
			t.Fatalf("expected error for %q", in)
		}
	}
}

func TestSerializeRoundTrip(t *testing.T) {
	vals := map[string]string{
		"A": "simple", "B": "with space", "C": "", "D": "multi\nline", "E": `quote " and \ back`, "F": "tab\there", "G": "a#b",
	}
	out := Serialize(vals, "")
	back, err := ParseString(out)
	if err != nil {
		t.Fatal(err, out)
	}
	if !reflect.DeepEqual(back, vals) {
		t.Fatalf("round trip mismatch:\n%s\ngot %#v", out, back)
	}
	if Serialize(map[string]string{"K": "v"}, "VITE_") != "VITE_K=v\n" {
		t.Fatal("prefix")
	}
}

func TestParseBOMAndCRLF(t *testing.T) {
	in := "\ufeffA=1\r\nB=\"x\r\ny\"\r\nexport C='z'\r\n"
	got, err := ParseString(in)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"A": "1", "B": "x\ny", "C": "z"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %#v want %#v", got, want)
	}
}
