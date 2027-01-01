# Clash VLESS for Surge

本地 Surge 模块：只读取用户自己填写的 HTTPS Clash YAML 订阅，将 `proxies` 列表中可兼容的 VLESS 节点转换为 Surge 策略，并创建一个独立的选择组。没有服务器端转换器、MITM、定时任务或第三方订阅转发。

## 安装与使用

要求 Surge iOS 6.1 / Mac 6.13 或更新版本（Core 6013000）。需要当前本地**可编辑**配置，已经存在 `[Proxy]` 与 `[Proxy Group]` 两个分段。托管、企业或远程引入的只读分段不能使用本模块写入，模块不会尝试绕过。如果当前使用只读托管配置，请先通过 Surge 自身功能切换到你有权编辑的本地配置。

1. 在 Surge 模块管理中安装下面的版本固定链接：
   `https://raw.githubusercontent.com/wh0isroot/surge-clash-vless/v1.0.1/surge-clash-vless.sgmodule`
2. 打开模块参数，在本地填写 `url`（HTTPS Clash YAML 订阅）及可选 `group`（默认 `Clash VLESS`）。URL 默认为 unset，留空或保留 unset 时完全不执行；不要把你的订阅地址发到 Issue 或公开仓库。
3. 在策略选择页（iOS）或菜单栏 Panels（Mac）点击 **Clash VLESS** 面板的刷新按钮，手动同步。首次会创建导入节点及专用选择组，后续只更新自己的节点。也支持显式 Shortcuts/脚本编辑器调用。不会更改规则、当前选中的策略或全局代理模式。
4. 可见结果包括同步数量、非 VLESS 忽略数、重复数及不兼容原因（仅分类和数量）。没有可兼容节点、下载失败或检查失败时，保留原有节点。

URL 只允许 HTTPS，不跟随 HTTP 重定向，不自动携带 Cookie，不允许 URL 内用户名密码。请使用最终 HTTPS 订阅地址；特殊字符需要正常 URL 百分号编码（不允许原始引号、逗号、竖线、片段或换行）。模块只以 Surge 自身的网络路径请求这个地址，并使用 Clash User-Agent 请求 YAML 格式。Surge 本身可能在本地流量查看器记录 URL；本模块不会打印、上传或在面板显示订阅地址、节点描述或 UUID。

## 兼容范围

| Clash VLESS | Surge |
| --- | --- |
| TCP / RAW | VLESS 普通传输；明确无 TLS 时不自动声称有加密 |
| TCP + TLS / REALITY / Vision | 按对应参数映射；REALITY 需要正确 SNI、公钥 |
| WebSocket / HTTPUpgrade | 路径与可安全表达的标题；不支持 Early Data |
| gRPC | TLS / REALITY，service name / authority / gun 或 multi |
| XHTTP / SplitHTTP | 基本 path / host / mode；额外参数暂不支持 |
| ALPN / TFO | 明确受支持的值 |
| 客户端指纹 | Surge 的 auto / apple-26 / chromium-155 / none；Clash chrome / safari 对应当前 Surge 同浏览器家族，而非原 uTLS 指纹的逐字节复刻 |

仅接受 UUID 格式 VLESS 身份；不接受其他协议或非 VLESS 类型。未实现的 VLESS Encryption（除 none）、mKCP、复杂 XHTTP extra、非 XUDP packet encoding、显式 udp:false（Surge VLESS 默认 XUDP 无等价关闭参数）、不支持的指纹或额外字段会明确拒绝该节点。不会忽略 TLS、REALITY、证书校验相关未知字段；skip-cert-verify:true 不导入，绝不自动关闭校验。不会将失败节点替换为 DIRECT 或其他协议。

## 配置修改边界与恢复

- Surge 模块原生不能直接覆盖 Proxy 或 Proxy Group。使用当前官方 `$httpAPI` 分段读写接口；确认目标分段可编辑、有明确文件和 revision，写入均携带原 revision。只有手动操作才下载与修改。
- 节点以唯一组前缀和标记块隔离。重复节点折叠；相同名称不同参数的节点获得稳定独立名称。遇到不属于该模块的相同策略名、前缀或策略组定义会停止，不覆盖。
- 策略组使用 Surge 原生 `include-all-proxies=true` 与唯一前缀过滤规则，不包含 DIRECT。原先已配置 include-all-proxies 的其他组可能按 Surge 自身规则包含新节点；模块不修改那些组。
- 初始同步先写入经过转换的节点，再创建专用组。官方 API 没有已文档化的跨分段原子事务；若第一次节点已写入但组创建失败，会显示部分成功。检查当前配置，再次手动刷新即可恢复，不会盲目回滚或覆盖并行编辑。
- 正常后续同步只写模块自己的 Proxy 标记块，策略组不需要重复写入。关闭模块停止更新，不会自动删除已经添加的本地节点/组；可以在 Surge 中手动删除指定组及该组的 BEGIN/END 标记块。若其他规则引用这些节点或组，Surge 原生校验会保护配置。
- 运行前确认当前本地配置，执行中不要切换配置。分段 revision 是 Surge 提供的实际并发控制；没有跨配置/分段的全局事务保证。
- 仅支持两个已经存在、有明确可编辑 revision 的分段。若分段缺失，请用 Surge 自身编辑模式创建后再同步；不会以无 revision 强行创建。

官方文档：[Module](https://manual.nssurge.com/profile/module.html) · [HTTP API](https://manual.nssurge.com/tools/http-api.html) · [Generic Script](https://manual.nssurge.com/scripting/generic.html) · [Information Panel](https://manual.nssurge.com/tools/panel.html) · [VLESS](https://manual.nssurge.com/policies/vless.html) · [Policy Including](https://manual.nssurge.com/policy-groups/policy-including.html) · [TLS](https://manual.nssurge.com/policies/tls.html)

## 开发

`node tools/build.mjs` 生成自包含脚本，`node tools/build.mjs --check` 检查源文件/生成物一致；`node --test test/*.test.cjs` 使用合成节点与模拟 Surge API 验证入口。无需 npm 下载。测试不连接真实订阅或真实用户配置。当前自动化测试覆盖文档定义的 API 字段，以及实际 Surge 6.13 CLI 只读元数据中观察到的 section 字段（测试使用合成值）；实际脚本 API 写入仍需在 Surge 客户端以合成配置做首次兼容性验收。

YAML 解析器为 js-yaml 4.1.1，MIT，见 `THIRD_PARTY_NOTICES.md` 与 `vendor/LICENSE-js-yaml.txt`。
