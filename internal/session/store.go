package session

import "sync"

// Store: every session, plus two lookup tables for the data plane:
//
//	byTEID: uplink   — the TEID in the GTP-U header → session
//	byUEIP: downlink — the destination IP of a packet from N6 → session
//
// The N4 goroutine writes (under Lock), the data plane goroutines read (under RLock).
type Store struct {
	mu       sync.RWMutex
	bySEID   map[uint64]*Session
	byTEID   map[uint32]*Session
	byUEIP   map[string]*Session
	nextSEID uint64
}

func NewStore() *Store {
	return &Store{bySEID: map[uint64]*Session{}, byTEID: map[uint32]*Session{}, byUEIP: map[string]*Session{}}
}

// Create allocates our SEID for a new session (1, 2, 3...).
func (s *Store) Create(remoteSEID uint64) *Session {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nextSEID++
	se := newSession(s.nextSEID, remoteSEID)
	s.bySEID[se.LocalSEID] = se
	return se
}

// Get finds a session by OUR SEID (the one the SMF writes in the header of Modification/Deletion).
func (s *Store) Get(seid uint64) *Session {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.bySEID[seid]
}

// Modify changes the rules of a session under the write lock, then rebuilds the lookup tables.
func (s *Store) Modify(fn func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	fn()
	s.reindex()
}

// Delete removes a session and returns it (nil if unknown).
func (s *Store) Delete(seid uint64) *Session {
	s.mu.Lock()
	defer s.mu.Unlock()
	se := s.bySEID[seid]
	delete(s.bySEID, seid)
	s.reindex()
	return se
}

// All returns every session (for the statistics printed at exit).
func (s *Store) All() []*Session {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*Session, 0, len(s.bySEID))
	for _, se := range s.bySEID {
		out = append(out, se)
	}
	return out
}

// reindex rebuilds byTEID and byUEIP from the PDRs (caller holds the write lock).
func (s *Store) reindex() {
	s.byTEID = map[uint32]*Session{}
	s.byUEIP = map[string]*Session{}
	for _, se := range s.bySEID {
		for _, p := range se.PDRs {
			if p.Src == IfAccess && p.TEID != 0 {
				s.byTEID[p.TEID] = se
			}
			if p.Src == IfCore && p.UEIP != nil {
				s.byUEIP[p.UEIP.String()] = se
			}
		}
	}
}
