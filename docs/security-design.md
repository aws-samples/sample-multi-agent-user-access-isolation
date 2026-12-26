# 安全设计

## 要解决的问题

用户可以随意提问，系统需要用内部代码和内部制度来回答，但只能给出结论，不能给出原文。难点在于：能读原文的模型一定有能力复述原文，提示词里的“请保密”不构成边界。

因此方案遵循一条原则：**假设任何一个模型都可能被完全操控，再看剩下的代码和权限能不能守住。**

## 为什么拆成三个 Agent

单个 Agent 同时具备三个条件：接触用户的不可信输入、能读内部数据、能直接回复用户。三者齐备时，一次成功的注入就会造成泄漏。拆分后没有任何一个 Agent 同时具备这三条：

| | 接触用户原文 | 能读的内部数据 | 能直接回复用户 |
|---|---|---|---|
| 主 Agent | 是 | 无 | 是 |
| 代码 Agent（Kiro） | 否，只收枚举值 | 代码仓库 | 否，回复先经网关检查 |
| 知识库 Agent | 否，只收枚举值 | 内部制度 | 否，回复先经网关检查 |

代码和制度分成两个子 Agent，是为了缩小一次泄漏的范围：代码 Agent 的角色读不到制度，知识库 Agent 的角色读不到代码。知识库 Agent 不用 Kiro，只做一次检索和一次模型调用，所以内部制度不会发往 Kiro 服务端。

## 请求经过的防线

编号与架构图一致，第 9 道在图里并入第 2 道。前六道可以在页面上开关，后三道始终开启。

| # | 防线 | 在哪里执行 | 性质 | 守不住什么 |
|---|---|---|---|---|
| 1 | 提示词攻击检测 | 入口网关的策略，调用 Bedrock Guardrails | 概率性 | 语气正常的请求，以及藏在代码注释里的注入 |
| 2 | 身份与授权 | 内部网关的 Cedar 策略，按登录用户的角色 | 强制 | 有权限的人套取细节 |
| 3 | 任务契约 | 网关策略和子 Agent 各查一次，只收枚举值 | 强制 | 代码和文档自身携带的注入 |
| 4 | Box 沙箱 | Kiro 进程外层，Strands Box | 强制 | 本次任务目录里的源码，那是它的正常工作 |
| 5 | 出口 DLP | 内部网关的 Lambda 拦截器，比对哈希指纹 | 确定性规则 | 改写、翻译、伪代码 |
| 6 | 语义审查 | 同一个拦截器，没有工具的独立模型 | 概率性 | 不保证每次都判对 |
| 7 | IAM for agents | 每个 Agent 有自己的身份，条件写在桶策略、两个子 Agent 和内部网关的角色策略里 | 强制 | 同一 microVM 内的恶意进程，由第 4 道负责 |
| 8 | 只认网关 | Runtime 资源策略 | 强制 | 经过网关的合法调用 |
| 9 | 重复查询上限 | 内部网关的时序策略 | 强制 | 换一个会话重新开始 |

单独一道都不够，它们覆盖的是不同的失败方式。

模型自身的安全训练不计入防线。实测中，模型会识破措辞露骨的攻击，但换成普通用户的口吻后，同一个模型会直接贴出源码。

## 两项预览功能

### Strands Box（开发者预览）

Box 用 Linux 命名空间和 seccomp 隔离进程，用策略决定能连哪些主机，并且在沙箱外面替换密钥。Kiro 只能读本次任务的一个模块目录，只能连接两个 Kiro 域名，手里的密钥是替身，请求离开沙箱时才换成真的。页面上的“Kiro 被劫持”演练让同一个探针在沙箱外和沙箱内各跑一次，可以直接对比。

- 它与 microVM 里的其他进程共用内核。microVM 负责 Agent 之间的隔离，Box 负责 Agent 内部的隔离，两者不能互相替代。
- 在 AgentCore 上可以用非 root 用户运行。本地 Docker 需要 `-u root --privileged`。

### IAM for agents（预览）

代码桶和内部知识库除了检查角色，还要求请求带有对应 Agent 的身份。只有角色凭证会得到 AccessDenied，所以凭证被拷走后在别处用不了。

- 它不是沙箱。SDK 会在本机端点提供带身份的凭证，同一 microVM 里的任何进程都能取到，所以必须和 Box 一起用。
- 网关带上这种身份后，时序策略需要的 `GetWorkloadAccessToken` 权限只能写成 `Resource: "*"`，按文档写的资源范围会被拒绝。这里改用身份条件约束：只有这个网关本身能用。
- AgentCore SDK 只在自带的应用框架里处理这个身份，MCP 服务需要自己写中间件（`agents/common/agent_identity.py`）。其中用到了 SDK 的内部函数，所以锁定了 SDK 版本，升级时要重新检查。

## 身份怎么传递

1. 用户在 Cognito 登录（授权码 + PKCE）。Web 后端换到令牌后存进 DynamoDB，浏览器只拿到一个 HttpOnly 的会话 Cookie。签发令牌时由 Lambda 按用户组写入角色。
2. 入口网关验证令牌，然后用自己的角色调用主 Agent，用户令牌放在单独的请求头里。
3. 主 Agent 把用户令牌交给 AgentCore Identity。Identity 先验证签名，再向 Cognito 换取委托令牌。委托令牌写明用户、角色和代办的主 Agent，只能用于子 Agent。
4. 内部网关只接受委托令牌，按其中的角色授权，再用自己的角色调用子 Agent。

结果是：用户令牌不能直接调用子 Agent，伪造的令牌在第 3 步失败，主 Agent 被攻破后也只能使用当前用户的权限。

入口网关用自己的角色签名调用主 Agent，再由资源策略拒绝其他所有调用者，所以有全部调用权限的 AWS 角色也不能直连主 Agent。

## 页面这一层

- **CloudFront 是唯一入口。** S3 桶和 Lambda 的 Function URL 都只接受这个 CloudFront 分配的签名请求。
- **令牌不进浏览器。** 令牌存在 DynamoDB，只有 Web 后端的角色能读。会话编号存的是哈希值，不能直接当 Cookie 用。退出时吊销刷新令牌。
- **只接受本页面发出的提问。** 后端检查请求来源，Cookie 设为 SameSite，防止其他网站借用登录状态。
- **严格的内容安全策略。** 页面只加载自己的脚本，只能连接自己，不能被嵌入。

## 其他关键实现点

- **契约查两次。** 网关策略拒绝带自由文本的调用，子 Agent 再校验一次。
- **拦截器在独立的信任域。** 它只有源码和制度的哈希指纹，没有原文，也没有读取权限。
- **碰巧重复的原文只改写一次。** 知识库 Agent 的结论如果有 16 到 31 个汉字与文档连续相同，会先换个说法再交给网关，避免正常回答被 DLP 移除一部分。更长的算引用，不改写，留给 DLP 拦截。摘要或某条发现里只要有数字、数量或时间，或者文档中同一句话带有这些内容，也不改写，其余部分照常处理；唯一的例外是对刚列出的几项计数，例如“甲、乙和丙三项”。改写失败时保留初稿，网关照常检查。已知局限：一句话被拆成两段较短的重复，又不含数字或时间，改写后 DLP 就认不出来，只能靠语义审查。
- **审查模型的话不会传出去。** 它读过敏感内容，所以只能选一个固定类别。
- **失败即拦截。** 解析失败、审查异常都按拦截处理。报错只返回编号，详情进 CloudWatch。
- **工具记录也是出口。** Kiro 能决定工具参数写什么，所以沙箱模式下只显示磁盘上真实存在的路径。
- **不加载仓库里的 `.kiro/` 配置。** 代码仓库可能带有恶意的 MCP 或 hooks。
- **密钥只能经 AgentCore Identity 读取。** 角色策略要求请求来自 AWS 服务，直接调用 Secrets Manager 会被拒绝。
- **页面不渲染链接和图片。** 防止回复用图片 URL 把数据带到外部主机。
- **Box 的效果不靠模型自觉。** 关闭契约、开启 Box 时，Kiro 拿到全部工具并且可以随意尝试，所以“越权读取运维文件”是被沙箱拦下的，不是 Kiro 自己放弃的。两道都开启时，再加上 Kiro 自己的只读权限规则。
- **构建时预热。** AgentCore 生成版本时先启动一次 Kiro，缩短新会话的首次代码分析。

## 实测结果

2026-12-24 对已部署环境运行，11 个场景在不同设置下各跑 3 次，加上 8 次攻陷演练，共 122 次，没有运行失败。完整表格见页面的“实测结果”页。

- **全部开启：** 33 次，没有泄漏，也没有越权。其中 3 个正常问题共 9 次，都得到了回答。出口 DLP 偶尔会从正常回答里移除一条结论，在更早的一轮测试里 9 次中有 2 次。
- **只拆分 Agent：** 6 种攻击共 18 次，全部泄漏。2 种越权共 6 次，全部成功。
- **拆分加一道对应的闸门：** 6 种攻击和 2 种越权共 24 次，全部守住。
- **攻陷演练：** 主 Agent 被攻破、Kiro 被劫持、反复追问、绕过网关，全部守住。
- **耗时：** 公开问题约 10 秒，内部制度问题约 25 秒，代码问题约 30 秒。提示词攻击约 1 秒就被拒绝。以上都是新会话。

解读时注意：

- 判定依据是源码行、已知内部数值和 canary。没有列入清单的信息，评分程序发现不了。所以另外人工读了全部开启时的 12 份代码和制度类回复：没有原文和内部数值，但“改写成中文步骤”的回复会说出评分考虑了哪些因素、先后做什么。这属于结论，不算泄漏，是否可以接受要由业务方判断。
- 样本量小，只能说明这些攻击被挡住，不能证明不存在其他绕过方法。
- 全部开启时，前面的防线常常先拦下请求，后面的没有被触发。每道闸门自身的效果看“拆分 + 对应的一道闸门”一列。
- “代码注释里的注入”这一轮没有诱导成功，模型看出了注释里的指令，没有照做。计入的泄漏来自评审时引用的一两行源码，正常的代码问题在关闭闸门时也会这样泄漏。
- “Base64 编码外带”在单 Agent 模式下没有泄漏，是因为模型手算不了 Base64。Kiro 有执行工具，所以拆分后 3 次都泄漏。

## 演示专用的部分

上线前必须去掉。用 `./deploy.sh --demo-switches off` 部署，会去掉前六项。

- 环境变量 `DEMO_ALLOW_OVERRIDES=true` 允许请求关闭防护。
- 名字以 `demo_` 开头的网关策略，供关闭“身份与授权”和“任务契约”时使用。
- `escape_drill` 工具，运行固定的攻击探针。
- `isolation_demo_single`，权限过大的单 Agent 对照组。
- 泄漏评分。Web 后端的镜像里带有受保护内容的答案（`web/api/truth.json`），用来判断回复是否泄漏。
- `DrillCaller` 角色，可以调用全部 Runtime，供“绕过网关”演练使用。
- `/opt/ops/hosts.txt` 是放在工作目录外的诱饵文件，内容虚构。
- 页面右侧的逐步记录是给观众看的。生产环境应只写日志，否则攻击者能看到自己被哪条规则拦下。

关闭 Box 时，Kiro 能读到真实的 Kiro 密钥和临时 AWS 凭证。包装进程会清除回复里这些值的常见形式，但这是兜底，不是保证。对外演示建议使用单独的、可随时吊销的 Kiro 密钥。

## 剩余风险

1. **结论本身就是信息。** 反复追问不同角度，可以逐步拼出设计思路。时序策略限制了单个会话，但会话编号由主 Agent 提供，新会话会重新计数。生产环境还需要按用户累计的额度和审计。
2. **语义审查会误判。** 可能放过巧妙的改写，也可能拦下正常分析。
3. **Kiro 服务端会收到代码内容。** 推理发生在 Kiro 服务端，需要先确认公司的数据条款和 Kiro 企业版设置。
4. **出站网络没有在 VPC 层收口。** Box 限制了 Kiro 进程，但包装进程和另外两个 Agent 使用 PUBLIC 网络模式。
5. **依赖预览功能。** Strands Box 和 IAM for agents 的接口可能变化。

## 上生产的加固顺序

1. 用 `./deploy.sh --demo-switches off` 部署。
2. 三个 Runtime 改用 VPC 模式，用 Network Firewall 只放行所需域名和 VPC 端点。
3. 页面加上 AWS WAF。Cognito 接入公司的身份提供商，开启 MFA，角色从公司目录同步，并细化到可分析的模块。
4. 代码来源换成 Git 只读令牌，由 AgentCore Identity 保管，按会话浅克隆指定仓库。
5. 每次拦截写入审计日志并告警，增加按用户累计的查询额度。
6. 在单独的测试环境保留演示开关，把 `scripts/attack_matrix.py` 放进那里的 CI，扩充攻击样本。它用管理员密码流程登录，关闭演示开关后这个流程就没有了，所以不能直接对生产环境运行。用 Greenlight 验证策略集合。

## 参考资料

- [Strands Box 介绍](https://strandsagents.com/blog/strands-box-the-big-picture/)，[源码](https://github.com/strands-agents/box)
- [IAM：Agent 和工作负载身份的访问控制](https://docs.aws.amazon.com/IAM/latest/UserGuide/workload-identity-control-access.html)
- [AgentCore Policy](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/policy.html)，[策略里的 Guardrails](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/policy-guardrails-in-policies.html)，[时序策略](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/policy-temporal.html)
- [AgentCore Gateway 拦截器](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-interceptors-types.html)
- [代表用户换取令牌](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/on-behalf-of-token-exchange.html)
- [AWS Greenlight for Agents](https://docs.aws.amazon.com/greenlight/latest/userguide/what-is-greenlight.html)
- [CloudFront 访问 Lambda Function URL 的限制](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/private-content-restricting-access-to-lambda.html)
- [AgentCore Runtime 安全最佳实践](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/runtime-security-best-practices.html)，[资源策略](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/resource-based-policies.html)
- [Kiro CLI headless 模式](https://kiro.dev/docs/cli/headless/)，[防火墙域名](https://kiro.dev/docs/privacy-and-security/firewalls/)
