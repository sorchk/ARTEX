//go:build linux

package server

import "syscall"

// processAlive 报告 pid 对应的进程是否还活着。
//
// 用法：kill(pid, 0) 不发信号，只做权限/存在性检查；返回 ESRCH ⇒ 进程没了。
func processAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	err := syscall.Kill(pid, 0)
	return err == nil || err == syscall.EPERM
}
