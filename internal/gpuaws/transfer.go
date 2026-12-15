package gpuaws

import (
	"context"
	"io"

	"github.com/Jaws-Platform/worker/internal/gputransfer"
)

// Transfer preserves the original Worker entry point for existing images.
func Transfer(ctx context.Context, inputs string, paths []string, header io.Reader, out io.Writer) error {
	return gputransfer.Transfer(ctx, inputs, paths, header, out)
}
