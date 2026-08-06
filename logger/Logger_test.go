package logger

import "testing"

type panicStringer struct{}

func (panicStringer) String() string {
	panic("formatted")
}

func TestDefaultDebugDoesNotFormat(t *testing.T) {
	Logger = nil
	Debug(panicStringer{})
}

func TestInitializedDefaultDebugDoesNotFormat(t *testing.T) {
	Logger = &defaultLogger{}
	Debug(panicStringer{})
}
