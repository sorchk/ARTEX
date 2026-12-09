//go:build !linux

package server

// processAlive 在非 Linux 平台上无法用 kill(pid,0) 探活：保守返回 true
// （让断言“进程已死”的用例失败而不是假装通过）。
func processAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	return true
}
