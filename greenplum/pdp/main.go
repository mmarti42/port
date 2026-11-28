// Command gp-pdp is exec'd by a GP6 background worker. It contains no C code or
// PostgreSQL runtime: the process boundary keeps the Go runtime out of forks.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"
)

func main() {
	var config Config
	flag.StringVar(&config.Socket, "socket", "", "private coordinator Unix socket")
	flag.StringVar(&config.Service, "service", "gpdb_dev", "expected Ranger service name")
	flag.StringVar(&config.Policies, "policies", "", "full ServicePolicies file")
	flag.StringVar(&config.Roles, "roles", "", "optional full RangerRoles file")
	flag.StringVar(&config.Tags, "tags", "", "optional full ServiceTags file")
	flag.StringVar(&config.UserStore, "userstore", "", "optional full RangerUserStore file")
	flag.DurationVar(&config.Poll, "poll", 200*time.Millisecond, "local snapshot polling interval")
	flag.Parse()
	if config.Socket == "" || config.Policies == "" || config.Poll <= 0 {
		log.Fatal("socket, policies, and a positive poll interval are required")
	}
	server, err := New(config)
	if err != nil {
		log.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(config.Socket), 0700); err != nil {
		log.Fatal(err)
	}
	if old, err := os.Lstat(config.Socket); err == nil {
		if old.Mode()&os.ModeSocket == 0 {
			log.Fatal("refusing to replace a non-socket path")
		}
		if owner, ok := old.Sys().(*syscall.Stat_t); !ok || owner.Uid != uint32(os.Geteuid()) {
			log.Fatal("socket belongs to another OS user")
		}
		if err := os.Remove(config.Socket); err != nil {
			log.Fatal(err)
		}
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: config.Socket, Net: "unix"})
	if err != nil {
		log.Fatal(err)
	}
	if err := os.Chmod(config.Socket, 0600); err != nil {
		listener.Close()
		log.Fatal(err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	parent := os.Getppid()
	go func() {
		ticker := time.NewTicker(config.Poll)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if os.Getppid() != parent {
					stop()
					return
				}
				if err := server.Reload(); err != nil {
					log.Printf("snapshot unavailable: %v", err)
				}
			}
		}
	}()
	go func() { <-ctx.Done(); listener.Close() }()
	log.Printf("gp-pdp ready pid=%d socket=%s", os.Getpid(), config.Socket)
	if err := server.Serve(ctx, listener); err != nil && ctx.Err() == nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
