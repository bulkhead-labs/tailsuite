// Package spellings tests that a policy form tailsuite can't read never counts
// as nobody (decision 0063). It holds every part of the policy, misspells one
// value of it at a time, alone and beside a valid one in the same list, and asks
// everything that reads a policy what it sees now. No lab runs. It holds no code
// of tailsuite's.
//
// A change that reads a new part of the policy fails TestEveryPartIsRegistered
// until that part has values, in the parts_*_test.go file for its section.
package spellings
