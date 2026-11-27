package cluster

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"encoding/gob"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lightning-bolt/lightning-bolt/internal/engine"
	"github.com/lightning-bolt/lightning-bolt/internal/generator"
)

type Manager struct {
	addr      string
	hash      string
	wordlist  string
	batchSize int

	// TLS Config
	certFile string
	keyFile  string
	caFile   string

	// Authentication PSK
	token string

	// Rules Flag
	rulesActive bool

	// Mask Pattern
	maskPattern string
	mask        *engine.Mask
	maskIdx     uint64

	allCandidates []string
	currentIndex  int
	indexMu       sync.Mutex

	activeConns map[string]*gob.Encoder
	connsMu     sync.Mutex

	totalTried uint64
	found      uint32
	foundPw    string
	startTime  time.Time

	doneChan chan struct{}
	doneOnce sync.Once
}

func NewManager(addr, hash, wordlist, maskPattern string, batchSize int, certFile, keyFile, caFile, token string, rulesActive bool) *Manager {
	return &Manager{
		addr:        addr,
		hash:        hash,
		wordlist:    wordlist,
		maskPattern: maskPattern,
		batchSize:   batchSize,
		certFile:    certFile,
		keyFile:     keyFile,
		caFile:      caFile,
		token:       token,
		rulesActive: rulesActive,
		activeConns: make(map[string]*gob.Encoder),
		doneChan:    make(chan struct{}),
	}
}

func (m *Manager) Start() error {
	var err error
	if m.maskPattern != "" {
		m.mask, err = engine.ParseMask(m.maskPattern)
		if err != nil {
			return fmt.Errorf("failed to parse mask: %w", err)
		}
	} else {
		f, err := os.Open(m.wordlist)
		if err != nil {
			return err
		}
		defer f.Close()

		var baseWords []string
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
		for sc.Scan() {
			cand := sc.Text()
			cand = strings.TrimSpace(cand)
			if cand != "" {
				baseWords = append(baseWords, cand)
			}
		}
		if err := sc.Err(); err != nil {
			return err
		}

		if m.rulesActive {
			m.allCandidates = generator.Generate(baseWords)
		} else {
			m.allCandidates = baseWords
		}
	}

	m.startTime = time.Now()

	// Print TUI Header and Config
	fmt.Printf("\n ⚡ LIGHTNING BOLT — Cluster Manager (Server)\n")
	fmt.Printf(" ─────────────────────────────────────────────────────────────\n")
	fmt.Printf(" [*] Mode       : Manager (TCP Gob over TLS)\n")
	fmt.Printf(" [*] Address    : %s\n", m.addr)
	if m.certFile != "" {
		fmt.Printf(" [*] Security   : TLS Enabled (mTLS: %t)\n", m.caFile != "")
	} else {
		fmt.Printf(" [*] Security   : Insecure TCP (No TLS)\n")
	}
	if m.token != "" {
		fmt.Printf(" [*] Auth Token : Enabled\n")
	} else {
		fmt.Printf(" [*] Auth Token : Disabled\n")
	}
	tgtDisp := m.hash
	if len(tgtDisp) > 48 {
		tgtDisp = tgtDisp[:45] + "..."
	}
	fmt.Printf(" [*] Target Hash: %s\n", tgtDisp)
	if m.maskPattern != "" {
		fmt.Printf(" [*] Mask       : %s\n", m.maskPattern)
		fmt.Printf(" [*] Keyspace   : %d candidates\n", m.mask.Keyspace())
	} else {
		fmt.Printf(" [*] Wordlist   : %s\n", m.wordlist)
	}
	fmt.Printf(" ─────────────────────────────────────────────────────────────\n")
	if m.maskPattern != "" {
		fmt.Printf(" [*] Initializing smart-mask generator... Done.\n")
	} else {
		fmt.Printf(" [*] Initializing wordlist streaming... Done.\n")
	}

	var l net.Listener
	if m.certFile != "" && m.keyFile != "" {
		cert, err := tls.LoadX509KeyPair(m.certFile, m.keyFile)
		if err != nil {
			return fmt.Errorf("failed to load key pair: %w", err)
		}

		config := &tls.Config{
			Certificates: []tls.Certificate{cert},
		}

		if m.caFile != "" {
			caCert, err := os.ReadFile(m.caFile)
			if err != nil {
				return fmt.Errorf("failed to read CA file: %w", err)
			}
			caCertPool := x509.NewCertPool()
			caCertPool.AppendCertsFromPEM(caCert)

			config.ClientCAs = caCertPool
			config.ClientAuth = tls.RequireAndVerifyClientCert
		}

		l, err = tls.Listen("tcp", m.addr, config)
		if err != nil {
			return err
		}
		fmt.Printf(" [*] Listening for workers (Secure TLS)...\n")
	} else {
		l, err = net.Listen("tcp", m.addr)
		if err != nil {
			return err
		}
		fmt.Printf(" [*] Listening for workers (Insecure TCP)...\n")
	}

	// Start progress reporter ticker for manager
	tickerDone := make(chan struct{})
	go func() {
		defer close(tickerDone)
		ticker := time.NewTicker(1000 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-m.doneChan:
				return
			case <-ticker.C:
				currentTried := atomic.LoadUint64(&m.totalTried)
				dur := time.Since(m.startTime).Seconds()
				hps := 0.0
				if dur > 0 {
					hps = float64(currentTried) / dur
				}
				m.connsMu.Lock()
				activeWorkers := len(m.activeConns)
				m.connsMu.Unlock()

				fmt.Printf("\r [00:%02d:%02d] Workers: %-3d | Candidates: %-8d | Speed: %-6.0f H/s",
					int(dur)/60, int(dur)%60, activeWorkers, currentTried, hps)
			}
		}
	}()

	// Accept connections loop
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				select {
				case <-m.doneChan:
					return
				default:
					fmt.Fprintf(os.Stderr, "Manager accept error: %v\n", err)
					return
				}
			}
			go m.handleWorker(conn)
		}
	}()

	<-m.doneChan
	<-tickerDone
	fmt.Printf("\r") // clear progress line

	elapsed := time.Since(m.startTime)
	tried := atomic.LoadUint64(&m.totalTried)
	fmt.Printf(" ─────────────────────────────────────────────────────────────\n")
	if atomic.LoadUint32(&m.found) == 1 {
		fmt.Printf(" [+] SUCCESS: Match reported to manager!\n")
		fmt.Printf("     ├─ Password : %s\n", m.foundPw)
		fmt.Printf("     ├─ Tried    : %d candidates (aggregate)\n", tried)
		fmt.Printf("     ├─ Duration : %s\n", elapsed.Round(time.Millisecond))
		fmt.Printf("     └─ Avg Rate : %.0f H/s (aggregate)\n", float64(tried)/elapsed.Seconds())
	} else {
		fmt.Printf(" [-] EXHAUSTED: Wordlist fully scanned. No match found.\n")
		fmt.Printf("     ├─ Tried    : %d candidates (aggregate)\n", tried)
		fmt.Printf("     ├─ Duration : %s\n", elapsed.Round(time.Millisecond))
		fmt.Printf("     └─ Avg Rate : %.0f H/s (aggregate)\n", float64(tried)/elapsed.Seconds())
	}
	fmt.Printf(" ─────────────────────────────────────────────────────────────\n")
	return nil
}

func (m *Manager) handleWorker(conn net.Conn) {
	defer conn.Close()

	dec := gob.NewDecoder(conn)
	enc := gob.NewEncoder(conn)

	var workerID string
	defer func() {
		if workerID != "" {
			m.connsMu.Lock()
			delete(m.activeConns, workerID)
			m.connsMu.Unlock()
			fmt.Printf("[*] Worker %s disconnected\n", workerID)
		}
		m.checkExhaustedIfDone()
	}()

	for {
		var msg Message
		err := dec.Decode(&msg)
		if err != nil {
			return // Connection closed
		}

		switch msg.Type {
		case "REGISTER":
			// Token verification
			if m.token != "" && msg.AuthToken != m.token {
				enc.Encode(Message{
					Type:    "REGISTER_ACK",
					Success: false,
					Error:   "Invalid or missing authentication token",
				})
				return
			}

			workerID = msg.WorkerID
			m.connsMu.Lock()
			m.activeConns[workerID] = enc
			m.connsMu.Unlock()

			fmt.Printf("[*] Registered worker: %s\n", workerID)
			err = enc.Encode(Message{Type: "REGISTER_ACK", Success: true})
			if err != nil {
				return
			}

		case "WORK_REQ":
			if workerID == "" {
				enc.Encode(Message{Type: "ERROR", Error: "Not registered"})
				return
			}

			// If already found, send empty work to signal stopping
			if atomic.LoadUint32(&m.found) == 1 {
				enc.Encode(Message{Type: "WORK_RESP", Candidates: nil})
				return
			}

			// Get next batch of candidates
			candidates, done := m.nextBatch()
			if done && len(candidates) == 0 {
				// Wordlist exhausted
				enc.Encode(Message{Type: "WORK_RESP", Candidates: nil})
				return
			}

			err = enc.Encode(Message{
				Type:       "WORK_RESP",
				Candidates: candidates,
				TargetHash: m.hash,
			})
			if err != nil {
				return
			}

		case "RESULT":
			if msg.Found {
				if atomic.CompareAndSwapUint32(&m.found, 0, 1) {
					m.foundPw = msg.Password
					atomic.AddUint64(&m.totalTried, uint64(msg.Tried))
					m.broadcastAbort()
					m.stop()
				}
				return
			} else {
				atomic.AddUint64(&m.totalTried, uint64(msg.Tried))
			}
		}
	}
}

func (m *Manager) nextBatch() ([]string, bool) {
	m.indexMu.Lock()
	defer m.indexMu.Unlock()

	if m.mask != nil {
		if m.maskIdx >= m.mask.Keyspace() {
			return nil, true // exhausted
		}
		var batch []string
		for i := 0; i < m.batchSize && m.maskIdx < m.mask.Keyspace(); i++ {
			batch = append(batch, m.mask.Generate(m.maskIdx))
			m.maskIdx++
		}
		isExhausted := m.maskIdx >= m.mask.Keyspace()
		return batch, isExhausted
	}

	if m.currentIndex >= len(m.allCandidates) {
		return nil, true // exhausted
	}

	end := m.currentIndex + m.batchSize
	if end > len(m.allCandidates) {
		end = len(m.allCandidates)
	}

	batch := m.allCandidates[m.currentIndex:end]
	m.currentIndex = end

	isExhausted := m.currentIndex >= len(m.allCandidates)
	return batch, isExhausted
}

func (m *Manager) broadcastAbort() {
	m.connsMu.Lock()
	defer m.connsMu.Unlock()

	abortMsg := Message{Type: "ABORT"}
	for id, enc := range m.activeConns {
		err := enc.Encode(abortMsg)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error sending ABORT to worker %s: %v\n", id, err)
		}
	}
}

func (m *Manager) checkExhaustedIfDone() {
	m.connsMu.Lock()
	connsCount := len(m.activeConns)
	m.connsMu.Unlock()

	m.indexMu.Lock()
	var exhausted bool
	if m.mask != nil {
		exhausted = m.maskIdx >= m.mask.Keyspace()
	} else {
		exhausted = m.currentIndex >= len(m.allCandidates)
	}
	m.indexMu.Unlock()

	if exhausted && connsCount == 0 {
		m.stop()
	}
}

func (m *Manager) stop() {
	m.doneOnce.Do(func() {
		close(m.doneChan)
	})
}
