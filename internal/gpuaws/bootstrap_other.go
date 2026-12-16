//go:build !linux

package gpuaws

import "context"

func loadHost(context.Context) (host, error) { return host{}, errHost }
func (host) prepare() error                  { return errHost }
func (host) prepared() ([]byte, error)       { return nil, errHost }
func (host) claim(Measurements) error        { return errHost }
func (host) retire(Measurements) error       { return errHost }
