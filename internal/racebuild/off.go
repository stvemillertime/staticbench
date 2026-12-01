//go:build !race

package racebuild

// On is true in a binary built with -race.
const On = false
