//go:build !linux

package gpuaws

import (
	"context"

	api "github.com/Jaws-Platform/contract/gpu"
)

func (host) pinnedPolicy(context.Context) (api.Enrollment, error) { return api.Enrollment{}, errHost }

func loadHost(context.Context) (host, error) { return host{}, errHost }
func (host) prepare() error                  { return errHost }
func (host) prepared() ([]byte, error)       { return nil, errHost }
func (host) claim(Measurements) error        { return errHost }
func (host) retire(Measurements) error       { return errHost }
