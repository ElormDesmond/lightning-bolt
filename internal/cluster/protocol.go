package cluster

// Message represents the unified packet format exchanged between the manager and workers.
type Message struct {
	Type       string   `gob:"type"`        // "REGISTER", "REGISTER_ACK", "WORK_REQ", "WORK_RESP", "RESULT", "ABORT"
	WorkerID   string   `gob:"worker_id"`   // Unique ID representing the worker node
	AuthToken  string   `gob:"auth_token"`  // Pre-shared authentication token
	Candidates []string `gob:"candidates"`  // Batch of candidate passwords to test
	TargetHash string   `gob:"target_hash"` // Target hash to crack
	Found      bool     `gob:"found"`       // True if password was found
	Password   string   `gob:"password"`    // Found password
	Tried      int      `gob:"tried"`       // Number of candidates tried in this batch
	Success    bool     `gob:"success"`     // Status code (e.g. for registration)
	Error      string   `gob:"error"`       // Error message if any
}
