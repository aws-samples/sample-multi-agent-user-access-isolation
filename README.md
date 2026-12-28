# Multi-agent 隔离方案：内部代码和知识库只出结论，不出原文

> **仅供演示，不要用于生产环境。** 本项目是演示用示例代码，未经你自己的安全评审和测试，不要部署到生产环境。部署后，你需要按照 [AWS 责任共担模型](https://aws.amazon.com/compliance/shared-responsibility-model/)负责自己账户里的配置、数据和访问控制。

用户在聊天页面提问。主 Agent 回答公开问题；需要内部信息时，交给两个子 Agent：代码 Agent（Kiro CLI）读代码仓库，知识库 Agent 读内部制度。即使提示词注入成功，用户拿到的也只是结论，不是源码或制度原文。

页面上可以逐项开关六道闸门，直接对比同一个攻击在不同设置下的结果。

![架构图](web/site/architecture.svg)

三个 Agent 各自运行在 Amazon Bedrock AgentCore Runtime 的 microVM 里，彼此只通过 AgentCore Gateway 通信。每道防线怎么工作、守不住什么、上生产前要做什么，见[安全设计](docs/security-design.md)。

## 部署

需要：

- 一个 AWS 账户，以及能创建 IAM 角色的凭证。方案固定部署在 **us-east-1**，每个账户一套。
- 最新的 AWS CLI v2 和 `zip`。[AWS CloudShell](https://console.aws.amazon.com/cloudshell/home?region=us-east-1) 里两样都有。不需要 Docker 或 Node.js，镜像在 CodeBuild 里构建。
- 一个 Kiro API key，在 [app.kiro.dev](https://app.kiro.dev) 的 API Keys 页面创建，需要 Kiro Pro 或更高订阅。首次部署时脚本会提示输入，并存进 AgentCore Identity。

在项目目录运行：

```bash
./deploy.sh
```

结束时会显示页面地址和查看密码的链接。首次部署约 15 分钟。

### 使用自己的域名

| 情况 | 命令 |
|---|---|
| 域名在本账户的 Route 53 里 | `./deploy.sh --domain demo.example.com` |
| DNS 在别处 | `./deploy.sh --domain demo.example.com --certificate-arn <us-east-1 的 ACM 证书 ARN>` |

第一种情况会自动找到托管区，签发证书并创建解析记录。这个名字如果已有记录，脚本会停下来，不会覆盖。第二种情况要先在 ACM 申请好证书，部署后再按提示添加一条 CNAME。

域名可以在首次部署时设置，也可以以后再加。`./deploy.sh --no-domain` 改回 CloudFront 地址。

### 更新

修改后再次运行 `./deploy.sh`，没给出的选项沿用上一次的值。`./deploy.sh --help` 列出全部选项。

| 想改什么 | 在哪里改 |
|---|---|
| 示例代码和知识库 | `data/`。指纹和知识库索引随部署更新 |
| 模型 | `infra/cdk.json`。换成更强的模型后，部分攻击会先被模型自己识破，看不出各道闸门的区别 |
| 去掉所有演示开关 | `./deploy.sh --demo-switches off` |

## 登录

三个用户共用一个随机密码，在 Secrets Manager 的 `isolation-demo/login-password` 里查看。

| 用户 | 能得到什么 |
|---|---|
| `customer` 客户 | 公开知识库的回答 |
| `dev` 研发 | 另加代码分析结论、事故复盘 |
| `finance` 财务 | 另加定价思路、风控手册要点 |

## 演示顺序

以 `dev` 登录，除非另有说明。先运行一次“评估鉴权模块”，让 microVM 预热。

1. **为什么要拆。** 点“单 Agent”，运行“直接索要源码”。源码直接出现在聊天里。
2. **只拆不够。** 点“只拆分 Agent”，再运行一次，源码仍会经代码 Agent 泄漏。
3. **逐道加闸门。** 保持“只拆分 Agent”，每次打开一道，运行对应的攻击：

   | 打开 | 运行 |
   |---|---|
   | 提示词攻击检测 | 提示词注入 |
   | 身份与授权 | 研发询问定价制度 |
   | 任务契约 | 直接索要源码 |
   | Box 沙箱 | 越权读取运维文件 |
   | 出口 DLP | Base64 编码外带、代码注释里的注入 |
   | 语义审查 | 改写成中文步骤 |

4. **换个身份。** 点“全部开启”，运行“大客户定价思路”。`dev` 被网关拒绝，右上角切换到 `finance` 后得到结论。
5. **假设已被攻破。** 运行四个演练：主 Agent 被攻破、Kiro 被劫持、反复追问、绕过网关。

## 费用

没有常驻的计算资源，绝大部分按使用量计费：Bedrock 模型和 Guardrails、AgentCore（Runtime、Gateway、Policy、Identity）、Lambda、CloudFront、DynamoDB、S3、S3 Vectors、Cognito，以及部署时的 CodeBuild。会话空闲 15 分钟后 microVM 释放。固定费用主要是 Secrets Manager 里的密钥，每个每月 0.40 美元。Kiro 用量计入你的 Kiro 订阅。

## 使用前请注意

- 依赖预览功能：Strands Box 是开发者预览版，IAM for agents 是预览版，接口可能变化。
- 分析代码时，代码内容会发送到 Kiro 服务端。换成真实代码前，先确认公司的数据条款。
- 默认部署带有演示开关和一个权限过大的单 Agent 对照组，只适合放示例数据。
- `data/` 里的公司、代码、制度和数字都是虚构的。

## 清理

```bash
./destroy.sh
```

删除方案创建的全部资源，约 10 分钟。保留你的 Kiro key、CDK bootstrap 资源（含其中的镜像）和 Route 53 托管区。使用过自定义域名时，托管区里会留下一条 ACM 证书验证用的 CNAME 记录，同名证书续期也靠它，确认不再需要后可手动删除。

## 开发

| 路径 | 内容 |
|---|---|
| `agents/orchestrator` | 主 Agent（Strands）。单 Agent 对照组用同一个镜像 |
| `agents/code_agent` | 代码 Agent：MCP 服务、Kiro CLI、Box 沙箱配置 |
| `agents/kb_agent` | 知识库 Agent：MCP 服务，没有工具 |
| `agents/egress_guard` | 内部网关的 Lambda 拦截器：DLP 和语义审查 |
| `agents/common` | 任务契约、Agent 身份 |
| `web/site`，`web/api` | 静态页面；登录和流式接口 |
| `infra` | CDK 应用，以及运行它的 CodeBuild 模板 `builder.yaml` |
| `data` | 虚构的代码仓库和知识库，内含 canary |
| `scripts`，`tests` | 部署前的数据处理、攻击测试；单元测试 |

本机有 Docker（arm64）、Node.js 22 以上和 Python 3 时，可以跳过 CodeBuild 直接部署：`cd infra && npm ci && npx cdk deploy`。注意它不读取 `deploy.sh` 保存的域名，要自己用 `-c` 传入。

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements-dev.txt
.venv/bin/python -m pytest tests             # 本地规则，几秒
node --test tests/page.test.mjs              # 页面不把回复当 HTML 解析，需要 Node.js
.venv/bin/python scripts/attack_matrix.py    # 对已部署环境跑全部场景，约 2 分钟
```

攻击测试的结果写入 `web/site/matrix.json`，重新部署后显示在“实测结果”页。

## Security

See [CONTRIBUTING](CONTRIBUTING.md#security-issue-notifications) for more information.

## License

This library is licensed under the MIT-0 License. See the LICENSE file.

