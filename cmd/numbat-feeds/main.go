// Command numbat-feeds builds the vulnerability dataset on a machine that can reach the internet. Copy the
// file across to import it into a Numbat server that cannot.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"time"

	"github.com/jusso-dev/numbat/internal/feeds"
	"github.com/jusso-dev/numbat/internal/outbound"
)

func main() {
	out := flag.String("out", "numbat-dataset.json.gz", "file to write")
	months := flag.Int("months", 24, "monthly Microsoft releases to include")
	toShip := flag.Bool("to-ship", false, "make the copy that goes inside the server: leave out the sources that Numbat may not pass on")
	caCert := flag.String("ca-cert", os.Getenv("NUMBAT_CA_CERT"), "extra certificate authority (PEM) to trust, for networks that inspect TLS")
	flag.Parse()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	b := feeds.NewBuilder(os.Getenv("NUMBAT_NVD_API_KEY"))
	client, err := outbound.Client(*caCert, 3*time.Minute)
	if err != nil {
		log.Fatal(err)
	}
	b.HTTP = client
	b.Months, b.ToShip = *months, *toShip
	b.Log = log.Printf
	d, err := b.Build(ctx)
	if err != nil {
		log.Fatalf("build dataset: %v", err)
	}

	// Written beside the target and renamed, so an interrupted run never leaves half a dataset.
	tmp, err := os.CreateTemp(filepath.Dir(*out), ".numbat-dataset-*")
	if err != nil {
		log.Fatal(err)
	}
	defer os.Remove(tmp.Name())
	if err := d.Write(tmp); err != nil {
		log.Fatal(err)
	}
	if err := tmp.Close(); err != nil {
		log.Fatal(err)
	}
	if err := os.Rename(tmp.Name(), *out); err != nil {
		log.Fatal(err)
	}
	fmt.Printf("Wrote %s: %d CVEs across %d product entries.\n", *out, len(d.Advisories), len(d.Affected))
	for _, s := range d.Sources {
		if s.Omitted {
			fmt.Printf("Left out: %s.\n", s.Name)
		}
		if len(s.Missing) > 0 {
			fmt.Printf("Warning: %s was incomplete. Missing: %v\n", s.Name, s.Missing)
		}
	}
}
