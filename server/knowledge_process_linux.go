//go:build linux

package server

import (
	"os/exec"
	"syscall"
)

// setProcessGroup 让 cmd 成为一个**新进程组**的组长。
//
// 为什么要新进程组：校验器脚本可能 fork 出孙进程（孙进程继承父进程的管道）。
// 超时时如果只杀 cmd.Process， 孙进程会活下来并继续攥着管道 ⇒ cmd.Wait 一直
// 阻塞 ⇒ HTTP 请求一直挂着（评审 I-2 实测：设 1s 超时，实际 20.2s 才返回，
// 且孙进程仍在运行）。
//
// 有了进程组，超时时用 kill(-pgid) 就能把**整组**一起杀掉。
func setProcessGroup(cmd *exec.Cmd) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Setpgid = true
}

// killProcessGroup 杀掉 cmd 所在的整个进程组（cmd 必须是 setProcessGroup 起的）。
//
// 先杀进程组，再退回到只杀主进程——进程组可能已经因为主进程先退出而消失，
// 那时 kill(-pgid) 会返回 ESRCH，不是错误。
func killProcessGroup(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	pgid := cmd.Process.Pid
	if pgid <= 0 {
		return
	}
	// 进程组整体 SIGKILL。
	if err := syscall.Kill(-pgid, syscall.SIGKILL); err != nil {
		// 进程组可能已经消失：退回到只杀主进程。
		_ = cmd.Process.Kill()
	}
}
