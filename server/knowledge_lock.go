package server

import "sync"

// 漏洞知识包：按产品的写锁。
//
// 谁会改产品目录？两个写者：
//   - 写回（PUT /api/knowledge/packs/{product}/files/{path}）
//   - 采纳（POST /api/knowledge/drafts/{id}/adopt）
//
// 两者撞在同一产品上会出三种事故：
//
//	R1 丢写：T1 备份产品 P 后写文件 A；T2 写文件 B 并拿到 200；T1 随后因校验
//	    失败回滚到 T1 的快照 ⇒ B 没了，而 B 的客户端看到的是 200。
//	R2 误报 409：backupProductDir 把产品目录整个改名走的窗口里，P 目录根本
//	    不存在；并发的一次重载把 P 判进「作废产品」集合 ⇒ T2 报「P 新判废」，
//	    于是一个本来完好的写入被拒了。
//	R3 采纳与 PUT 撞车：采纳在改写目录的同时 PUT 在备份 ⇒ 备份快照可能是
//	    半写树，或者 PUT 的回滚覆盖掉已采纳（已指纹校验）的树。
//
// 所以锁的粒度是**产品**，持有范围覆盖两个写者的整个关键段：写回从写前基线
// 采样开始（基线必须在锁内采样，否则 R2 会从锁外溜回来），采纳从备份开始到
// 草稿状态落库为止。
//
// 为什么不用数据库事务：这两个路径改的是文件系统里的目录，没有行可以锁；
// 而且目录改名无法回滚——事务回滚不了「目录已经挪走」这件事。只有当 pack
// root 会被多个 server 进程共享时才需要跨进程序列化（syscall.Flock 或
// pg_advisory_lock）；本项目是单进程 web server，所以到进程内的锁为止。
//
// 读路径不取这把锁：读的时候产品目录可能正在被改名，页面会短暂看见「产品
// 不在了」。读不改磁盘，让它等写锁会把整页卡住；这个短暂窗口由统计卡上的
// issue 呈现。

// lockKnowledgeProduct 锁住某个产品的写路径，返回解锁函数。
//
// 用 sync.Map 而不是普通 map：稳态下每个产品只有一把锁，读多写少（只有
// 第一次写某产品时才建锁），所以 sync.Map 的读路径无锁开销正好合适。
func (s *Server) lockKnowledgeProduct(product string) func() {
	v, _ := s.knowledgeLocks.LoadOrStore(product, &sync.Mutex{})
	mu := v.(*sync.Mutex)
	mu.Lock()
	return mu.Unlock
}
