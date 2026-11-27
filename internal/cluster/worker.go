package cluster

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/gob"
	"fmt"
	"net"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lightning-bolt/lightning-bolt/internal/engine"
)

type Worker struct {
	addr     string
	threads  int
	workerID string

	// TLS Config
	useTLS   bool
	certFile string
	keyFile  string
	caFile   string
	insecure bool

	// Authentication PSK
	token string
}

func NewWorker(addr string, threads int, useTLS bool, certFile, keyFile, caFile string, insecure bool, token string) *Worker {
	if threads <= 0 {
		threads = runtime.NumCPU() / 2
		if threads < 1 {
			threads = 1
		}
	}
	hostname, err := os.Hostname()
	if err != nil {
		hostname = "unknown"
	}
	workerID := fmt.Sprintf("%s-%d-%d", hostname, os.Getpid(), time.Now().UnixNano()%100000)

	return &Worker{
		addr:     addr,
		threads:  threads,
		workerID: workerID,
		useTLS:   useTLS,
		certFile: certFile,
		keyFile:  keyFile,
		caFile:   caFile,
		insecure: insecure,
		token:    token,
	}
}

func (w *Worker) Start() error {
	fmt.Printf("\n ⚡ LIGHTNING BOLT — Cluster Worker (Node)\n")
	fmt.Printf(" ─────────────────────────────────────────────────────────────\n")
	fmt.Printf(" [*] Node ID    : %s\n", w.workerID)
	fmt.Printf(" [*] Threads    : %d\n", w.threads)
	if w.useTLS {
		fmt.Printf(" [*] Security   : TLS Enabled (InsecureSkipVerify: %t)\n", w.insecure)
	} else {
		fmt.Printf(" [*] Security   : Insecure TCP (No TLS)\n")
	}
	fmt.Printf(" ─────────────────────────────────────────────────────────────\n")
	fmt.Printf(" [*] Connecting to manager at %s... ", w.addr)

	var conn net.Conn
	var err error
	if w.useTLS {
		config := &tls.Config{
			InsecureSkipVerify: w.insecure,
		}

		if w.certFile != "" && w.keyFile != "" {
			cert, err := tls.LoadX509KeyPair(w.certFile, w.keyFile)
			if err != nil {
				fmt.Printf("Failed.\n")
				return fmt.Errorf("failed to load key pair: %w", err)
			}
			config.Certificates = []tls.Certificate{cert}
		}

		if w.caFile != "" {
			caCert, err := os.ReadFile(w.caFile)
			if err != nil {
				fmt.Printf("Failed.\n")
				return fmt.Errorf("failed to read CA file: %w", err)
			}
			caCertPool := x509.NewCertPool()
			caCertPool.AppendCertsFromPEM(caCert)
			config.RootCAs = caCertPool
		}

		conn, err = tls.Dial("tcp", w.addr, config)
		if err != nil {
			fmt.Printf("Failed.\n")
			return err
		}
		fmt.Printf("Connected securely.\n")
	} else {
		conn, err = net.Dial("tcp", w.addr)
		if err != nil {
			fmt.Printf("Failed.\n")
			return err
		}
		fmt.Printf("Connected.\n")
	}
	defer conn.Close()

	enc := gob.NewEncoder(conn)
	dec := gob.NewDecoder(conn)

	// Channels for async network reading
	recvChan := make(chan Message, 5)
	errChan := make(chan error, 1)

	// Receiver loop
	go func() {
		for {
			var msg Message
			err := dec.Decode(&msg)
			if err != nil {
				errChan <- err
				return
			}
			recvChan <- msg
		}
	}()

	// Register
	err = enc.Encode(Message{
		Type:      "REGISTER",
		WorkerID:  w.workerID,
		AuthToken: w.token,
	})
	if err != nil {
		return err
	}

	// Wait for REGISTER_ACK or error
	select {
	case ack := <-recvChan:
		if ack.Type != "REGISTER_ACK" || !ack.Success {
			errMsg := "registration rejected by manager"
			if ack.Error != "" {
				errMsg += ": " + ack.Error
			}
			return fmt.Errorf("%s", errMsg)
		}
		fmt.Println("[+] Registration successful")
	case err := <-errChan:
		return fmt.Errorf("connection error during registration: %w", err)
	case <-time.After(5 * time.Second):
		return fmt.Errorf("timeout waiting for registration response")
	}

	// Main job loop
	for {
		// Request work
		err = enc.Encode(Message{
			Type:     "WORK_REQ",
			WorkerID: w.workerID,
		})
		if err != nil {
			return err
		}

		// Read work response
		var resp Message
		select {
		case resp = <-recvChan:
			if resp.Type == "ABORT" {
				fmt.Println("[*] Abort received from manager")
				return nil
			}
			if resp.Type != "WORK_RESP" {
				return fmt.Errorf("unexpected message type: %s", resp.Type)
			}
		case err := <-errChan:
			return fmt.Errorf("connection lost: %w", err)
		}

		// Empty candidates list signals work is exhausted or already found
		if len(resp.Candidates) == 0 {
			fmt.Println("[*] No more work available, shutting down worker")
			return nil
		}

		// Crack the batch
		ctx, cancel := context.WithCancel(context.Background())
		candidatesChan := make(chan string, len(resp.Candidates))
		for _, cand := range resp.Candidates {
			candidatesChan <- cand
		}
		close(candidatesChan)

		var (
			wg      sync.WaitGroup
			found   uint32
			foundPw string
			tried   uint64
		)

		for i := 0; i < w.threads; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				h := engine.NewHasher()
				defer h.Close()

				for cand := range candidatesChan {
					select {
					case <-ctx.Done():
						return
					default:
					}

					atomic.AddUint64(&tried, 1)
					ok, err := h.Verify(cand, resp.TargetHash)
					if err != nil {
						fmt.Fprintf(os.Stderr, "Worker hashing error: %v\n", err)
						cancel()
						return
					}
					if ok {
						if atomic.CompareAndSwapUint32(&found, 0, 1) {
							foundPw = cand
							cancel()
						}
						return
					}
				}
			}()
		}

		// Monitor local cracking completion or external abort
		crackDone := make(chan struct{})
		go func() {
			wg.Wait()
			close(crackDone)
		}()

		var aborted bool
		select {
		case <-crackDone:
			// Completed the batch normally
		case msg := <-recvChan:
			if msg.Type == "ABORT" {
				fmt.Println("[*] Abort signal received during processing, stopping...")
				aborted = true
				cancel()
				<-crackDone
			}
		case err := <-errChan:
			fmt.Fprintf(os.Stderr, "[!] Connection lost during processing: %v\n", err)
			aborted = true
			cancel()
			<-crackDone
			return err
		}

		cancel() // Ensure resources are cleaned up

		if aborted {
			return nil
		}

		// Report result
		isFound := atomic.LoadUint32(&found) == 1
		resultMsg := Message{
			Type:     "RESULT",
			WorkerID: w.workerID,
			Tried:    int(atomic.LoadUint64(&tried)),
			Found:    isFound,
			Password: foundPw,
		}

		err = enc.Encode(resultMsg)
		if err != nil {
			return err
		}

		if isFound {
			fmt.Printf("[+] Batch completed: MATCH FOUND: %s\n", foundPw)
			return nil
		}
	}
}
