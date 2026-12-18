package backend

import (
	"errors"
	"sync"
)

// Vault storage calls cross the plugin RPC boundary. Parallelize large
// metadata pages with a fixed small worker bound. Retain the existing page
// lock, always preserve order, and discard the full result on any failure.
func (r *request) inventoryItems(names []string) ([]data, error) {
	items := make([]data, len(names))
	workers := min(4, 1+len(names)/16)
	var wg sync.WaitGroup
	failures := make([]error, workers)
	for offset := range workers {
		wg.Go(func() {
			defer func() {
				if recover() != nil {
					failures[offset] = errors.New("inventory read failed")
				}
			}()
			for i := offset; i < len(names); i += workers {
				if err := r.ctx.Err(); err != nil {
					failures[offset] = err
					return
				}
				// findKey bypasses the request-local (non-concurrent) decoded key map.
				k, err := r.findKey(names[i])
				if err != nil {
					failures[offset] = err
					return
				}
				if k == nil {
					failures[offset] = problem("key not found")
					return
				}
				items[i] = r.keyView(k)
			}
		})
	}
	wg.Wait()
	for _, err := range failures {
		if err != nil {
			return nil, err
		}
	}
	return items, nil
}
