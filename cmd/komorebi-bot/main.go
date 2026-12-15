// Command komorebi-bot creates a local signing key or sends a public post.
package main

import (
	"context"
	"crypto/mldsa"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"strings"

	qrcode "github.com/skip2/go-qrcode"
	"github.com/ieee0824/komorebi-client"
	"github.com/ieee0824/komorebi-client/internal/posttext"
)

func main() {
	log.SetFlags(0)
	origin := flag.String("origin", "https://komorebi.ast.moe", "trusted authority")
	account := flag.String("account", "", "account identifier from Bot settings")
	path := flag.String("key", "", "private key file")
	name := flag.String("name", "", "display name")
	reply := flag.String("reply", "", "parent post digest")
	qr := flag.Bool("qr", false, "display approval QR in a dark terminal")
	flag.Parse()
	if *path == "" || flag.NArg() != 1 {
		log.Fatal("usage: komorebi-bot -key FILE [options] init|link|post")
	}
	c, err := client.New(*origin)
	check(err)
	if flag.Arg(0) == "init" {
		k, err := mldsa.GenerateKey(mldsa.MLDSA65())
		check(err)
		f, err := os.OpenFile(*path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		check(err)
		_, err = f.Write(k.Bytes())
		check(err)
		check(f.Close())
	}
	f, err := os.Open(*path)
	check(err)
	defer f.Close()
	info, err := f.Stat()
	check(err)
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		log.Fatal("use a private regular key file (chmod 600)")
	}
	seed, err := io.ReadAll(io.LimitReader(f, 64))
	check(err)
	k, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
	check(err)
	switch flag.Arg(0) {
	case "link", "init":
		id, err := client.BotID(k.PublicKey())
		check(err)
		fmt.Fprintln(os.Stderr, "Bot:", id)
		link := strings.TrimSuffix(*origin, "/") + "/?bot=" + id + "#settings"
		if *qr {
			code, err := qrcode.New(link, qrcode.Medium)
			check(err)
			fmt.Fprintln(os.Stderr, code.ToSmallString(false))
		}
		fmt.Println(link)
	case "post":
		// Allow a final newline from the terminal in addition to the full body.
		body, err := io.ReadAll(io.LimitReader(os.Stdin, posttext.MaxBodyBytes+2))
		check(err)
		if len(body) > posttext.MaxBodyBytes+1 {
			log.Fatal("input too long")
		}
		p, err := c.PublishBot(context.Background(), k, *account, client.Draft{Name: *name, Body: strings.TrimSuffix(string(body), "\n"), ReplyTo: *reply})
		check(err)
		fmt.Println(p.ID)
	default:
		log.Fatal("expected init, link or post")
	}
}
func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}
