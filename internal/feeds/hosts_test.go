package feeds

import (
	"os"
	"reflect"
	"strings"
	"testing"
)

func TestEveryHostIsDocumented(t *testing.T) {
	hosts := DefaultEndpoints.Hosts()
	if fields := reflect.TypeFor[Endpoints]().NumField(); len(hosts) != fields {
		t.Errorf("there are %d sources, and %d hosts in the list that customers compare with their firewall", fields, len(hosts))
	}
	doc, err := os.ReadFile("../../docs/vulnerability-data.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range hosts {
		if !strings.Contains(string(doc), "| `"+h+"` |") {
			t.Errorf("the guide does not say to allow %s", h)
		}
	}
}
