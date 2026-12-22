package intra

import (
	"errors"
	"fmt"
	"io"
	"testing"
)

func TestIsAbnormalConnErr(t *testing.T) {
	if !isAbnormalConnErr(errors.Join(io.EOF, errors.New("dial failed"))) {
		t.Fatal("expected Join(io.EOF, dial failed) to be abnormal")
	}
	if isAbnormalConnErr(fmt.Errorf("wrap: %w", io.EOF)) {
		t.Fatal("expected wrapped io.EOF to be normal")
	}
}
