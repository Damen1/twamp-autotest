# twamp-autotest

TWAMP (RFC 5357 / RFC 4656) & TWAMP Light 自动化协议一致性测试工具，面向 Linux 内网离线环境部署，支持 Unauthenticated 模式（并支持覆写 `mode` 进行负面测试）、IPv4/IPv6 双栈、Web 可视化、REST API 与 CLI。

## 快速开始

### 1. 离线打包（联网机器）
```bash
bash deploy/pack_offline.sh
```

### 2. 离线安装（目标内网 Linux）
```bash
bash deploy/install_offline.sh
```

### 3. 启动 Web 服务
```bash
python3 backend/main.py
# 默认监听 http://0.0.0.0:8000
```

### 4. CLI 执行
```bash
# 按 suite 执行并导出 JSON 报告
python3 backend/cli.py --target 192.168.10.1 --iface eth1 --suite rfc5357_control --out backend/reports/run_01.json

# 指定单个用例 + IPv6
python3 backend/cli.py --target 2001:db8::1 --ipv6 --case LIGHT_001 --out backend/reports/light_01.json
```

## 目录说明
- `config.yaml`：默认目标基站、端口、网卡、超时配置
- `deploy/`：离线依赖打包与安装脚本
- `backend/core/`：报文构造、Control TCP 状态机、Test UDP 发包、tcpdump 抓包、YAML 用例执行器
- `backend/cases/`：内置 10 条 `MUST` / `SHOULD` YAML 测试用例
- `backend/reports/`：SQLite 数据库、JSON 报告与 PCAP 输出目录
- `frontend/`：Vue 3 + Element Plus + ECharts 前端工程
