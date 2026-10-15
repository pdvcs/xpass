package cli

import (
	"github.com/pdvcs/xpass/internal/entry"
	"github.com/spf13/cobra"
)

type field struct{ key, value string }

// addFieldFlags adds the flags that write well-known fields into an entry.
func addFieldFlags(c *cobra.Command) {
	c.Flags().StringP("username", "u", "", "Store a username alongside the password")
	c.Flags().String("url", "", "Store a URL alongside the password")
}

// fieldValues reads and validates the field flags. Call it before prompting
// for anything, so bad input fails immediately.
func fieldValues(cmd *cobra.Command) ([]field, error) {
	var fields []field
	for _, f := range []struct{ flag, key string }{
		{"username", entry.Username},
		{"url", entry.URL},
	} {
		v, _ := cmd.Flags().GetString(f.flag)
		if v == "" {
			continue
		}
		if err := entry.New("").Set(f.key, v); err != nil {
			return nil, err
		}
		fields = append(fields, field{f.key, v})
	}
	return fields, nil
}

func applyFields(e *entry.Entry, fields []field) error {
	for _, f := range fields {
		if err := e.Set(f.key, f.value); err != nil {
			return err
		}
	}
	return nil
}
