//go:build linux || darwin || windows

package secmem

// lockBudgetError is a lock refusal that the lock budget caused. It adds a
// match for ErrLockBudget to an error that already names the budget, and
// leaves its text and its chain, the errno included, as they are.
type lockBudgetError struct{ err error }

func (e lockBudgetError) Error() string { return e.err.Error() }
func (e lockBudgetError) Unwrap() error { return e.err }

func (e lockBudgetError) Is(target error) bool {
	return target == ErrLockBudget //nolint:errorlint // Is compares, errors.Is walks the chain.
}
