package tui

import "staticbench/internal/config"

// readUI reads ui.toml once its writer has written what it was handed:
// the App writes it off the UI goroutine.
func readUI(path string) (config.UI, error) {
	flushUI(path)
	return config.ReadUI(path)
}

// saveUIDrain is saveUI with the write's answer applied, as the program
// would.
func saveUIDrain(a *App) {
	a.saveUI()
	_, c := a.Update(nil)
	drain(a, c)
}
