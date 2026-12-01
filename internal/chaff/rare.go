package chaff

// rare.fuse holds the exact-tier keys of strings seen in fewer than T
// goodware files, raw and normalized, as a
// filter only: no counts and no OS bits. A hit is still exact chaff, shown
// as "chaff: exact (<T gw)". It is a fuse file (fusefile.go) whose min-df
// field holds T.
const (
	// RareFile is the rare exact strings' file name inside a build.
	RareFile    = "rare.fuse"
	rareMagic   = "SBCHRF01"
	rareVersion = 1
)

// Rare is a mapped rare.fuse.
type Rare struct{ *fuseFile }

// OpenRare maps and validates a rare.fuse.
func OpenRare(path string) (*Rare, error) {
	f, err := openFuseFile(path, rareMagic, rareVersion, "rare.fuse")
	if err != nil {
		return nil, err
	}
	return &Rare{f}, nil
}

func parseRare(data []byte) (*Rare, error) {
	f, err := parseFuseFile(data, rareMagic, rareVersion, "rare.fuse")
	if err != nil {
		return nil, err
	}
	if f.h.n != 0 || f.h.minDF < 2 {
		return nil, corrupt("rare.fuse with n %d, T %d", f.h.n, f.h.minDF)
	}
	return &Rare{f}, nil
}

// Below is T: every key in the filter was seen in fewer than T goodware
// files.
func (r *Rare) Below() int { return int(r.h.minDF) }

// close and err are Close and Err for a possibly nil *Rare.
func (r *Rare) close() error {
	if r == nil {
		return nil
	}
	return r.Close()
}

func (r *Rare) err() error {
	if r == nil {
		return nil
	}
	return r.Err()
}
