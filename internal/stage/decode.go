package stage

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

// strict decodes one JSON value. It refuses members that out does not have and
// members written twice, which another reader could understand differently.
func strict(raw []byte, out any) error {
	if err := unrepeated(json.NewDecoder(bytes.NewReader(raw))); err != nil {
		return err
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(out); err != nil {
		return err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return errors.New("expected one JSON value")
	}
	return nil
}

func unrepeated(d *json.Decoder) error {
	token, err := d.Token()
	if err != nil {
		return err
	}
	open, nested := token.(json.Delim)
	if !nested {
		return nil
	}
	seen := map[string]bool{}
	for d.More() {
		if open == '{' {
			key, err := d.Token()
			if err != nil {
				return err
			}
			name, _ := key.(string)
			if name != strings.ToLower(name) {
				// Go would read it as the member in lower case.
				return fmt.Errorf("member %q is not in lower case", name)
			}
			if seen[name] {
				return fmt.Errorf("member %q is written twice", name)
			}
			seen[name] = true
		}
		if err := unrepeated(d); err != nil {
			return err
		}
	}
	_, err = d.Token()
	return err
}
