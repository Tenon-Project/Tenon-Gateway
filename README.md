# Tenon Gateway

Tenon 集群管理系统的 Go 节点网关，位于 Panel 与 Tenon-Node 之间，承担节点 mTLS 接入、反向 gRPC 隧道、节点控制请求转发、终端与实时数据 WebSocket 桥接、遥测数据接收与写入。

## 主要能力

- **节点 mTLS 接入**：校验节点客户端证书链、SPIFFE 身份与证书指纹，支持内置 CA、CRL 撤销同步和证书热加载。
- **反向 gRPC 隧道**：节点主动建立双向隧道，网关将 Panel 的节点 RPC 请求通过隧道转发到节点，避免节点暴露入站端口。
- **节点 RPC 策略同步**：从 Panel 拉取由 proto 生成的节点方法策略快照，在网关侧执行方法白名单、超时上限与未知方法拒绝。
- **实时与终端桥接**：为浏览器提供节点实时状态与终端 WebSocket 会话，校验一次性票据并限制消息大小与来源。
- **遥测接收**：接收节点遥测批次并写入 TDengine；TDengine 不可用时通过 Redis 降级队列交给 Panel Worker 处理。
- **内部服务**：通过独立内部 gRPC 端口向 Panel Worker 提供网关状态、路由与节点调用能力。

## 构建

要求 Go 1.26 或更高版本。

```bash
go build ./cmd/tenon-gateway
go test ./...
go test -race ./...
go vet ./...
```

也可以使用仓库内 `Dockerfile` 构建容器镜像。

## 运行

```bash
TENON_GATEWAY_INTERNAL_SECRET=... \
GATEWAY_TLS_CERT_PATH=/path/server.crt \
GATEWAY_TLS_KEY_PATH=/path/server.key \
GATEWAY_CA_CERT_PATH=/path/ca.pem \
REDIS_URL=redis://127.0.0.1:6379 \
./tenon-gateway
```

常用环境变量：

| 变量 | 默认值 | 说明 |
| --- | --- | --- |
| `GATEWAY_ID` | 主机名 | 网关实例标识 |
| `GATEWAY_MTLS_ADDR` | `:8443` | 节点 mTLS 接入地址 |
| `GATEWAY_INTERNAL_GRPC_ADDR` | `:9443` | Panel 内部 gRPC 地址 |
| `GATEWAY_INTERNAL_ADVERTISE_ADDR` | 由内部地址推导 | 注册到 Redis 的内部可达地址 |
| `GATEWAY_WS_ADDR` | `:8090` | 节点实时/终端 WebSocket 地址 |
| `TENON_GATEWAY_INTERNAL_SECRET` | 空 | Panel 与网关共享的内部密钥；为空时内部服务拒绝请求 |
| `TENON_PANEL_INTERNAL_URL` | `http://127.0.0.1:8000` | Panel 内部 API 地址，用于策略同步 |
| `GATEWAY_TLS_CERT_PATH` / `GATEWAY_TLS_KEY_PATH` | 空 | 网关服务端证书与私钥 |
| `GATEWAY_CA_CERT_PATH` | 空 | 节点客户端 CA 证书 |
| `REDIS_URL` | `redis://localhost:6379` | Redis 连接串，用于路由、事件与遥测降级 |
| `TDENGINE_URL` / `TDENGINE_USER` / `TDENGINE_PASSWORD` / `TDENGINE_DB` | 空 / `root` / `taosdata` / `tenon` | TDengine REST 连接配置；为空时遥测走降级路径 |
| `GATEWAY_TERMINAL_RECORD_DIR` | `data/terminal_records` | 终端录像临时目录 |
| `GATEWAY_WS_ALLOWED_ORIGINS` | 空 | 允许的 WebSocket Origin，逗号分隔 |
| `GATEWAY_CRL_SYNC_INTERVAL` | `60s` | 证书撤销列表同步间隔 |
| `GATEWAY_CA_RELOAD_INTERVAL` | `60s` | CA 证书重载间隔 |

完整配置项见 [`internal/config/config.go`](internal/config/config.go)。

## 目录结构

```text
cmd/tenon-gateway/   进程入口
internal/config/     环境变量配置
internal/contract/   节点 RPC 策略与运行时快照
internal/events/     Redis Stream 事件桥
internal/internalrpc/Panel 内部 gRPC 服务
internal/pki/        节点证书链与 CRL 校验
internal/proxy/      节点 RPC 转发与背压控制
internal/telemetry/  遥测接收与 TDengine 写入
internal/tunnel/     节点反向 gRPC 隧道管理
internal/wsbridge/   节点实时与终端 WebSocket 桥接
pkg/tenonproto/      生成的 protobuf 类型
```

## 相关仓库

- Panel / Web：[Tenon](https://github.com/Tenon-Project/Tenon)
- 节点客户端：[Tenon-Node](https://github.com/Tenon-Project/Tenon-Node)
- 前端：[Tenon-UI](https://github.com/Tenon-Project/Tenon-UI)

## 许可证

本项目使用 GNU General Public License v3.0，详见 [LICENSE](LICENSE)。
