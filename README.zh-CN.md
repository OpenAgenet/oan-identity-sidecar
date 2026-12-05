<!-- Copyright (c) 2026 OpenAgenet contributors -->
<!--
Initial author: JINLIANG XU
Email: jlxufly@gmail.com
-->

# OAN身份边车

[English](README.md) | [简体中文](README.zh-CN.md)

`oan-identity-sidecar`是部署在现有智能体、MCP服务器或HTTP服务旁的OpenAgenet（OAN）本地身份边界。对于不便直接集成身份运行时的工作负载，它提供请求签名、对端核验、VP执行和已验证主体传递。

身份边车针对单个受保护工作负载优化，为其提供稳定的本地入站和出站边界，同时由身份运行时保存密钥、凭证、策略、挑战状态和审计记录。现有服务代码可以继续使用原生请求响应模型，只消费精简的已验证主体，无需处理DID文档或完整VP。

该组件明确区分本地进程信任和远程身份。环回连接或stdio子进程只能证明本地可达；OAN双向身份核验仍需签名消息、对端证据、受众与请求绑定以及身份运行时结论。独立后端凭证还可阻止同机进程绕过保护入口。

身份边车适合单个智能体容器、MCP服务器、A2A服务或传统HTTP应用。需要共享多租户路由的部署可使用身份网关，能够直接嵌入身份运行时的应用则可以不部署外部边界组件。

身份边车通过认证IPC把身份状态、密钥、凭证、策略和密码运算交给`oan-identity-runtime`。

## 当前能力

- HTTP、MCP和A2A兼容请求的保护入口；
- Unix Socket与Windows命名管道身份运行时IPC；
- 本地IPC所有者和进程绑定；
- 身份信封、受众、时间、Nonce、摘要和签名校验；
- 运行时执行的出站签名与响应验证；
- 已验证主体注入及伪造身份头清理；
- `disabled`、`optional`和`required` VP策略；
- 持有方VP请求验证和VP创建；
- 验证方VC/VP及实时信任状态检查；
- Ed25519、SM2和ML-DSA-44 VP边界；
- 流式响应、断连处理和SSE终止证明；
- 后端凭证和绕过保护；
- 配置检查及启动前检查。

入站链路验证外部身份信封，移除伪造OAN头，执行配置的VP模式，再由身份运行时核验持有方、验证方、请求、凭证、状态和信任绑定。只有得到允许结论后，边车才生成后端请求，并附加有界`VerifiedPrincipal`字段和不透明回执标识。

出站链路把后端结构化操作转换为受控运行时签名意图。需要VP时，身份运行时先验证远端VP请求，选择本地身份和完整凭证，生成VP，并绑定确切方法、目标、内容类型、正文摘要、对端、会话和操作。

请求和响应证明覆盖真实协议对象，而不是平行的演示信封。适配器保留MCP和A2A关联关系、HTTP方法和目标、必要的重复头行为、取消和有界流式语义。SSE终止证明验证可防止临时数据被当作最终可信输出。

本地部署边界包括身份运行时Bearer认证、调用方和租户绑定、Unix Socket所有者或Windows运行时进程固定、后端凭证、保留头移除、正文限制、超时及诊断脱敏，用于在所选操作系统安全假设下同时防范远程伪造和同机绕过。

VP按部署显式启用。关闭模式保持既有签名信封链路；可选模式允许VP缺席但拒绝无效材料；必选模式在VP缺少、过旧、格式错误、绑定不匹配或能力不支持时，于后端执行前阻断。

## 集成模型

```text
智能体 / MCP服务器 / HTTP服务
              |
              v
          OAN身份边车
              |
              | 本地认证IPC
              v
          OAN身份运行时
```

只有在单个工作负载需要外置保护边界时才需要边车；能够直接嵌入身份运行时的应用可以不部署边车。

## VP执行

`vpMode`默认关闭。启用后，边车先验证签名请求信封，再由身份运行时检查持有方、验证方、请求绑定、内嵌凭证、凭证状态和当前信任证据。

`required`模式在失败时阻断后端分发；`optional`模式区分VP缺席和VP无效。后端只收到受限的已验证主体字段和不透明回执标识，不接收完整VP或VC。

## 配置与运行

以[`examples/config.json`](examples/config.json)为起点：

```powershell
cargo run -- capabilities
cargo run -- check-config examples/config.json
cargo run -- check-serving-config examples/config.json
cargo run -- serve examples/config.json
```

## 构建与测试

本仓需要相邻目录中的`oan-protocol-common`。

```powershell
cargo fmt --all --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-targets
```

组件集成用例见[`test-cases/README.md`](test-cases/README.md)。

## 许可证

本仓采用`Apache-2.0`许可证。
