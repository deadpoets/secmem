// Package logrus is a minimal stand-in for github.com/sirupsen/logrus, whose
// Fatal ends the process through a function value no analyzer can follow.
package logrus

func Fatal(args ...any) {}
func Info(args ...any)  {}

type Entry struct{}

func (e *Entry) Fatalf(format string, args ...any) {}
