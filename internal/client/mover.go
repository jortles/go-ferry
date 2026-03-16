// Package client provides transport implementations for the ferry agent.
// All code in this package must compile for both linux and windows.
package client

// Mover is the common interface all transport clients implement.
type Mover interface {
	Put(localPath, remoteName string) error
	Get(remoteName, localDest string) error
	List() ([]string, error)
	Close() error
}
