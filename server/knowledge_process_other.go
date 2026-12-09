//go:build !linux

package server

import "os/exec"

// setProcessGroup 在非 Linux 平台上不做任何事。
//
// 进程组隔离（Setpgid + kill(-pgid)）依赖 POSIX 的进程组语义，本仓库只在
// Linux 上部署，其它平台退化成「只杀主进程」。
func setProcessGroup(cmd *exec.Cmd) {}

// killProcessGroup 在非 Linux 平台上只杀主进程。
func killProcessGroup(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	_ = cmd.Process.Kill()
}
